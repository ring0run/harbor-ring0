"""Harbor and Terminal-Bench compatible microVM environment backed by ring0-sdk."""

from __future__ import annotations

import asyncio
import logging
import pathlib
import re
import time
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Mapping, Sequence, TypeVar

from ring0_sdk import (
    CredentialRule,
    DebugArtifact,
    DoomLoopGuard,
    EgressVcrPolicy,
    HibernateResult,
    NetworkPolicy,
    RewindResult,
    Ring0Client,
    Ring0Error,
    Sandbox,
    StopResult,
    VolumeMountSpec,
    WakeResult,
)

logger = logging.getLogger(__name__)
_T = TypeVar("_T")


def _is_not_running_error(exc: Ring0Error) -> bool:
    """Return True if the server rejected the call pre-execution because the sandbox is not running."""
    msg = str(exc).lower()
    if exc.code in ("sandbox_hibernated", "invalid_state", "failed_precondition"):
        return "not running" in msg or "hibernated" in msg or exc.code == "sandbox_hibernated"
    if exc.status in (409, 412, 502) or exc.code in ("conflict", "node_rpc_error"):
        return "is not running" in msg or "hibernated" in msg
    return False


def _sanitize_placeholder_segment(name: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "_", name.strip().lower()).strip("_")
    return cleaned or "secret"


@dataclass(frozen=True)
class VaultSecretBinding:
    """Declarative host-side org Vault secret injection rule.

    The real secret stays in the encrypted org vault outside KVM; only the placeholder
    string is placed into guest environment variables.
    """

    secret_name: str
    domain: str
    env_var: str | None = None
    header_name: str = "Authorization"
    placeholder: str | None = None
    methods: tuple[str, ...] = ()
    path_prefix: str = ""

    def resolved_env_var(self) -> str:
        return (self.env_var or self.secret_name).strip()

    def resolved_placeholder(self) -> str:
        if self.placeholder is not None:
            return self.placeholder
        return f"ring0_ph_{_sanitize_placeholder_segment(self.secret_name)}"

    def resolved_secret_ref(self) -> str:
        name = self.secret_name.strip()
        if not name:
            raise ValueError("VaultSecretBinding.secret_name must not be empty")
        return name if name.startswith("secret:") else f"secret:{name}"


def build_safe_yolo_policy(
    *,
    outbound: str | None = None,
    inbound: str = "ring0-only",
    allow_domains: Sequence[str] = (),
    vault_secrets: Sequence[VaultSecretBinding] = (),
    base_policy: NetworkPolicy | Mapping[str, Any] | None = None,
    max_llm_spend_usd: float | None = None,
    vcr_cassette_id: str | None = None,
    vcr_domains: Sequence[str] = (),
    vcr_mode: str = "replay",
    vcr_on_miss: str = "fail",
) -> tuple[NetworkPolicy, dict[str, str]]:
    """Build a Safe YOLO NetworkPolicy and placeholder-only guest env vars."""
    base_dict: dict[str, Any] = {}
    if isinstance(base_policy, NetworkPolicy):
        base_dict = base_policy.to_dict()
        base_model = replace(base_policy)
    elif isinstance(base_policy, Mapping):
        base_dict = dict(base_policy)
        base_model = NetworkPolicy.from_dict(base_dict)
    else:
        base_model = NetworkPolicy()

    domains: list[str] = []
    seen_domains: set[str] = set()
    for d in list(base_dict.get("allow_domains") or []) + list(allow_domains):
        clean = str(d).strip()
        if clean and clean not in seen_domains:
            seen_domains.add(clean)
            domains.append(clean)

    credentials: list[CredentialRule] = []
    for raw_cred in base_dict.get("credentials") or []:
        if isinstance(raw_cred, CredentialRule):
            credentials.append(raw_cred)
        elif isinstance(raw_cred, Mapping):
            credentials.append(CredentialRule.from_dict(raw_cred))

    env_placeholders: dict[str, str] = {}
    for binding in vault_secrets:
        domain = binding.domain.strip()
        if not domain:
            raise ValueError(f"VaultSecretBinding for '{binding.secret_name}' requires a domain")
        if domain not in seen_domains:
            seen_domains.add(domain)
            domains.append(domain)
        placeholder = binding.resolved_placeholder()
        credentials.append(
            CredentialRule(
                domain=domain,
                methods=list(binding.methods),
                path_prefix=binding.path_prefix,
                header_name=binding.header_name,
                placeholder=placeholder,
                secret_ref=binding.resolved_secret_ref(),
            )
        )
        env_key = binding.resolved_env_var()
        if env_key:
            env_placeholders[env_key] = placeholder

    doom_loop_guard: DoomLoopGuard | None = None
    raw_dlg = base_dict.get("doom_loop_guard")
    if isinstance(raw_dlg, DoomLoopGuard):
        doom_loop_guard = raw_dlg
    elif isinstance(raw_dlg, Mapping):
        doom_loop_guard = DoomLoopGuard.from_dict(raw_dlg)

    if max_llm_spend_usd is not None:
        if max_llm_spend_usd <= 0:
            raise ValueError(f"max_llm_spend_usd must be positive, got {max_llm_spend_usd}")
        doom_loop_guard = DoomLoopGuard(
            enabled=True,
            max_spend_usd=float(max_llm_spend_usd),
            max_input_tokens=doom_loop_guard.max_input_tokens if doom_loop_guard else 0,
            max_output_tokens=doom_loop_guard.max_output_tokens if doom_loop_guard else 0,
            max_repeated_errors=doom_loop_guard.max_repeated_errors if doom_loop_guard else 0,
            max_stalled_turns=doom_loop_guard.max_stalled_turns if doom_loop_guard else 0,
            action=doom_loop_guard.action if doom_loop_guard else "hibernate",
            webhook_url=doom_loop_guard.webhook_url if doom_loop_guard else "",
            freeze_debug_artifact=(
                doom_loop_guard.freeze_debug_artifact if doom_loop_guard else True
            ),
            llm_domains=list(doom_loop_guard.llm_domains) if doom_loop_guard else [],
        )

    vcr: EgressVcrPolicy | None = None
    raw_vcr = base_dict.get("vcr")
    if isinstance(raw_vcr, EgressVcrPolicy):
        vcr = raw_vcr
    elif isinstance(raw_vcr, Mapping):
        vcr = EgressVcrPolicy.from_dict(raw_vcr)
    if vcr_cassette_id:
        vcr = EgressVcrPolicy(
            mode=vcr_mode,
            cassette_id=vcr_cassette_id,
            domains=list(vcr_domains) if vcr_domains else list(domains),
            on_miss=vcr_on_miss,
        )

    explicit_outbound = (
        outbound.strip().lower() if isinstance(outbound, str) and outbound.strip() else None
    )
    raw_base_outbound = base_dict.get("outbound")
    base_outbound_raw = (
        str(raw_base_outbound).strip().lower()
        if raw_base_outbound is not None and str(raw_base_outbound).strip()
        else None
    )
    # NetworkPolicy.outbound defaults to "open" in ring0_sdk; do not treat that dataclass
    # default as an explicit unrestricted-egress choice when callers omit outbound.
    if isinstance(base_policy, NetworkPolicy) and base_outbound_raw == "open":
        base_outbound = None
    else:
        base_outbound = base_outbound_raw

    eff_outbound = (
        explicit_outbound
        or base_outbound
        or ("allow" if (domains or credentials) else "deny")
    )
    if eff_outbound == "deny" and (domains or credentials):
        raise ValueError(
            "Cannot combine outbound='deny' with allow_domains or vault_secrets; "
            "set outbound='allow' or leave outbound=None to infer 'allow'"
        )
    if eff_outbound == "open" and domains and explicit_outbound != "open":
        raise ValueError(
            "Cannot combine effective outbound='open' with allow_domains without passing "
            "outbound='open' explicitly; omit outbound='open' to enforce the allowlist"
        )

    eff_inbound = str(base_dict.get("inbound") or inbound)
    policy = replace(
        base_model,
        outbound=eff_outbound,
        inbound=eff_inbound,
        allow_domains=domains,
        credentials=credentials,
        doom_loop_guard=doom_loop_guard,
        vcr=vcr,
    )
    return policy, env_placeholders


@dataclass
class Ring0HarborConfig:
    """Configuration for a Harbor / Terminal-Bench Ring0 microVM evaluation environment."""

    name: str | None = None
    size: str = "small"
    region: str | None = None
    template: str | None = None
    from_snapshot: str | None = None
    environment: str | None = None
    workdir: str = "/workspace"
    idle_hibernate_secs: int = 300
    hard_ttl_secs: int = 3600
    ttl_action: str = "stop"
    nested_kvm: bool = False
    outbound: str | None = None
    allow_domains: list[str] = field(default_factory=list)
    vault_secrets: list[VaultSecretBinding] = field(default_factory=list)
    network_policy: NetworkPolicy | Mapping[str, Any] | None = None
    env_vars: dict[str, str] = field(default_factory=dict)
    volumes: list[VolumeMountSpec | Mapping[str, Any]] = field(default_factory=list)
    max_llm_spend_usd: float | None = None
    rewind_buffer_size: int = 8
    auto_checkpoint_on_exec: bool = False
    freeze_on_failure: bool = True
    freeze_ttl_hours: int = 48
    max_auto_freezes: int | None = None
    vcr_cassette_id: str | None = None
    vcr_domains: list[str] = field(default_factory=list)
    vcr_mode: str = "replay"
    vcr_on_miss: str = "fail"
    auto_wake: bool = True
    destroy_forks_on_cleanup: bool = True


@dataclass(frozen=True)
class HarborCrashArtifact:
    """Frozen immutable Live Crash Artifact and signed receipt from a failing eval step."""

    sandbox_id: str
    artifact_id: str
    receipt_id: str
    reason: str
    exit_code: int | None
    artifact: DebugArtifact | None = None


@dataclass(frozen=True)
class HarborExecResult:
    """Structured command execution result compatible with Harbor / Terminal-Bench runners."""

    sandbox_id: str
    command: str
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    truncated: bool
    timed_out: bool
    crash_artifact: HarborCrashArtifact | None = None
    crash_artifact_error: str | None = None

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


@dataclass
class HarborCheckpointFork:
    """Result of capturing a semantic checkpoint and live-forking an eval environment."""

    parent_sandbox_id: str
    sandbox_id: str
    checkpoint_id: str | None
    environment: Ring0HarborEnvironment


class Ring0HarborEnvironment:
    """Harbor and Terminal-Bench sandbox environment backed by a dedicated ring0.run microVM.

    Supports both synchronous and asyncio runners, Safe YOLO network lockdown, live RAM
    checkpoint branching (`fork_checkpoint`), and automatic `freeze_on_failure` debug artifacts.
    """

    def __init__(
        self,
        *,
        client: Ring0Client | None = None,
        api_url: str | None = None,
        edge_url: str | None = None,
        api_key: str | None = None,
        config: Ring0HarborConfig | None = None,
        sandbox_id: str | None = None,
    ) -> None:
        self.client = client or Ring0Client(api_url=api_url, edge_url=edge_url, api_key=api_key)
        self.config = config or Ring0HarborConfig()
        self._sandbox_id = sandbox_id
        self._sandbox: Sandbox | None = None
        self._last_activity_monotonic: float | None = None
        self._child_environments: list[Ring0HarborEnvironment] = []
        self._crash_artifacts: list[HarborCrashArtifact] = []
        self._auto_freeze_count = 0

    @property
    def sandbox_id(self) -> str | None:
        return self._sandbox.id if self._sandbox is not None else self._sandbox_id

    @property
    def sandbox(self) -> Sandbox | None:
        return self._sandbox

    @property
    def crash_artifacts(self) -> tuple[HarborCrashArtifact, ...]:
        return tuple(self._crash_artifacts)

    def _require_sandbox_id(self) -> str:
        sid = self.sandbox_id
        if not sid:
            raise RuntimeError("Ring0HarborEnvironment has not been started yet; call start() first")
        return sid

    def _ensure_awake(self, *, force_refresh: bool = False) -> str:
        sid = self._require_sandbox_id()
        if not self.config.auto_wake:
            return sid
        idle_secs = (
            self._sandbox.idle_hibernate_secs
            if self._sandbox is not None
            else self.config.idle_hibernate_secs
        )
        possibly_idle = (
            self._last_activity_monotonic is not None
            and idle_secs > 0
            and (time.monotonic() - self._last_activity_monotonic) >= idle_secs
        )
        if force_refresh or self._sandbox is None or possibly_idle:
            self._sandbox = self.client.get_sandbox(sid)
        if self._sandbox is not None and self._sandbox.state == "hibernated":
            woke = self.client.wake_sandbox(sid)
            self._sandbox = woke.sandbox
        return sid

    def _call_with_auto_wake(self, op: Callable[[str], _T]) -> tuple[str, _T]:
        sid = self._ensure_awake()
        try:
            result = op(sid)
        except Ring0Error as exc:
            if not self.config.auto_wake or not _is_not_running_error(exc):
                raise
            refreshed = self.client.get_sandbox(sid)
            self._sandbox = refreshed
            if refreshed.state != "hibernated":
                raise
            woke = self.client.wake_sandbox(sid)
            self._sandbox = woke.sandbox
            result = op(sid)
        self._last_activity_monotonic = time.monotonic()
        return sid, result

    def start(self, *, name: str | None = None, idempotency_key: str | None = None) -> Sandbox:
        """Boot (or attach to) the isolated microVM configured with Safe YOLO egress."""
        if self._sandbox is not None:
            return self._sandbox

        if self._sandbox_id is not None:
            sbx = self.client.get_sandbox(self._sandbox_id)
            if self.config.auto_wake and sbx.state == "hibernated":
                sbx = self.client.wake_sandbox(sbx.id).sandbox
            self._sandbox = sbx
            self._last_activity_monotonic = time.monotonic()
            return sbx

        policy, placeholder_env = build_safe_yolo_policy(
            outbound=self.config.outbound,
            allow_domains=self.config.allow_domains,
            vault_secrets=self.config.vault_secrets,
            base_policy=self.config.network_policy,
            max_llm_spend_usd=self.config.max_llm_spend_usd,
            vcr_cassette_id=self.config.vcr_cassette_id,
            vcr_domains=self.config.vcr_domains,
            vcr_mode=self.config.vcr_mode,
            vcr_on_miss=self.config.vcr_on_miss,
        )
        merged_env = {**placeholder_env, **self.config.env_vars}

        sbx = self.client.create_sandbox(
            name=name or self.config.name,
            size=self.config.size,
            region=self.config.region,
            nested_kvm=self.config.nested_kvm,
            from_snapshot=self.config.from_snapshot,
            template=self.config.template,
            environment=self.config.environment,
            idle_hibernate_secs=self.config.idle_hibernate_secs,
            hard_ttl_secs=self.config.hard_ttl_secs,
            ttl_action=self.config.ttl_action,
            env_vars=merged_env or None,
            network_policy=policy,
            max_llm_spend_usd=self.config.max_llm_spend_usd,
            volumes=self.config.volumes or None,
            rewind_buffer_size=self.config.rewind_buffer_size,
            auto_checkpoint_on_exec=self.config.auto_checkpoint_on_exec,
            idempotency_key=idempotency_key,
        )
        self._sandbox = sbx
        self._sandbox_id = sbx.id
        self._last_activity_monotonic = time.monotonic()
        return sbx

    def exec(
        self,
        command: str,
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_secs: int | None = None,
        stdin: str | None = None,
        max_output_bytes: int | None = None,
        freeze_on_failure: bool | None = None,
        freeze_ttl_hours: int | None = None,
    ) -> HarborExecResult:
        """Run a shell command inside the microVM, optionally freezing a crash artifact on failure."""
        sid, res = self._call_with_auto_wake(
            lambda target_sid: self.client.exec(
                target_sid,
                command,
                cwd=cwd or self.config.workdir,
                env=env,
                timeout_secs=timeout_secs,
                stdin=stdin,
                max_output_bytes=max_output_bytes,
            )
        )
        should_freeze = (
            self.config.freeze_on_failure if freeze_on_failure is None else freeze_on_failure
        )
        crash_artifact: HarborCrashArtifact | None = None
        crash_artifact_error: str | None = None
        if should_freeze and (res.exit_code != 0 or res.timed_out):
            within_freeze_limit = (
                self.config.max_auto_freezes is None
                or self._auto_freeze_count < self.config.max_auto_freezes
            )
            if within_freeze_limit:
                reason = (
                    f"command timed out: {command[:160]}"
                    if res.timed_out
                    else f"command exited {res.exit_code}: {command[:160]}"
                )
                try:
                    crash_artifact = self.capture_crash_artifact(
                        reason=reason,
                        exit_code=res.exit_code,
                        include_ram=True,
                        ttl_hours=freeze_ttl_hours or self.config.freeze_ttl_hours,
                    )
                    self._auto_freeze_count += 1
                except Exception as exc:
                    crash_artifact_error = str(exc)
                    logger.warning(
                        "Best-effort crash artifact freeze failed for sandbox %s: %s",
                        sid,
                        exc,
                    )

        return HarborExecResult(
            sandbox_id=sid,
            command=command,
            exit_code=res.exit_code,
            stdout=res.stdout,
            stderr=res.stderr,
            duration_ms=res.duration_ms,
            truncated=res.truncated,
            timed_out=res.timed_out,
            crash_artifact=crash_artifact,
            crash_artifact_error=crash_artifact_error,
        )

    def upload_file(
        self,
        source: str | pathlib.Path | bytes,
        remote_path: str,
        *,
        mode: int | None = None,
    ) -> int:
        """Upload a local file path or raw bytes into the microVM and return bytes written."""
        if isinstance(source, (bytes, bytearray)):
            payload: str | bytes = bytes(source)
        else:
            local = pathlib.Path(source)
            payload = local.read_bytes()
        _, result = self._call_with_auto_wake(
            lambda target_sid: self.client.write_file(
                target_sid, remote_path, payload, mode=mode
            )
        )
        return result.bytes_written

    def download_file(
        self,
        remote_path: str,
        local_path: str | pathlib.Path | None = None,
        *,
        max_bytes: int | None = None,
    ) -> bytes:
        """Download a file from the microVM as raw bytes, optionally writing it locally."""
        _, raw = self._call_with_auto_wake(
            lambda target_sid: self.client.read_file(
                target_sid, remote_path, max_bytes=max_bytes, raw=True
            )
        )
        if local_path is not None:
            dest = pathlib.Path(local_path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
        return raw

    def fork_checkpoint(
        self,
        *,
        label: str | None = None,
        fork_name: str | None = None,
        mode: str = "live_ram_and_disk",
        network_policy: NetworkPolicy | Mapping[str, Any] | None = None,
        capture_checkpoint: bool = True,
    ) -> HarborCheckpointFork:
        """Capture a semantic RAM+disk checkpoint and fork a live child evaluation environment."""
        checkpoint_id: str | None = None
        if capture_checkpoint and (self.config.rewind_buffer_size > 0 or label is not None):
            sid, cp = self._call_with_auto_wake(
                lambda target_sid: self.client.create_checkpoint(
                    target_sid,
                    label=label or "harbor-checkpoint",
                    include_ram=(mode == "live_ram_and_disk"),
                    trigger="harbor_eval",
                )
            )
            checkpoint_id = cp.checkpoint.id
        else:
            sid = self._require_sandbox_id()

        sid, forked = self._call_with_auto_wake(
            lambda target_sid: self.client.fork_sandbox(
                target_sid,
                name=fork_name or (f"{self.config.name or target_sid}-{label or 'fork'}"),
                mode=mode,
                network_policy=network_policy,
                from_checkpoint_id=checkpoint_id,
            )
        )
        child = Ring0HarborEnvironment(
            client=self.client,
            config=self.config,
            sandbox_id=forked.id,
        )
        child._sandbox = forked
        child._last_activity_monotonic = time.monotonic()
        self._child_environments.append(child)
        return HarborCheckpointFork(
            parent_sandbox_id=sid,
            sandbox_id=forked.id,
            checkpoint_id=checkpoint_id,
            environment=child,
        )

    def rewind(self, checkpoint_id: str | None = None) -> RewindResult:
        """Rewind the running microVM in place to a previous semantic checkpoint."""
        sid = self._require_sandbox_id()
        return self.client.rewind_sandbox(sid, checkpoint_id=checkpoint_id)

    def capture_crash_artifact(
        self,
        *,
        reason: str | None = None,
        exit_code: int | None = None,
        include_ram: bool = True,
        ttl_hours: int | None = None,
    ) -> HarborCrashArtifact:
        """Freeze an immutable Live Crash Artifact (RAM + disk + redacted egress trace) and signed receipt."""
        sid = self._require_sandbox_id()
        eff_reason = reason or "harbor evaluation failure"
        frozen = self.client.freeze_debug_artifact(
            sid,
            include_ram=include_ram,
            reason=eff_reason,
            exit_code=exit_code,
            ttl_hours=ttl_hours or self.config.freeze_ttl_hours,
        )
        artifact = HarborCrashArtifact(
            sandbox_id=sid,
            artifact_id=frozen.artifact.id,
            receipt_id=frozen.receipt.id,
            reason=eff_reason,
            exit_code=exit_code,
            artifact=frozen.artifact,
        )
        self._crash_artifacts.append(artifact)
        return artifact

    def hibernate(self, *, archive: bool | None = None) -> HibernateResult:
        """Hibernate the microVM to pause compute billing while preserving RAM and disk state."""
        sid = self._require_sandbox_id()
        res = self.client.hibernate_sandbox(sid, archive=archive)
        self._sandbox = res.sandbox
        return res

    def wake(self, *, reason: str | None = None) -> WakeResult:
        """Wake a hibernated microVM with live RAM and open processes intact."""
        sid = self._require_sandbox_id()
        res = self.client.wake_sandbox(sid, reason=reason)
        self._sandbox = res.sandbox
        self._last_activity_monotonic = time.monotonic()
        return res

    def stop(self, *, take_final_snapshot: bool = False) -> StopResult:
        """Stop the microVM cleanly, optionally capturing a final disk snapshot."""
        sid = self._require_sandbox_id()
        res = self.client.stop_sandbox(sid, take_final_snapshot=take_final_snapshot)
        self._sandbox = res.sandbox
        return res

    def destroy(self, *, destroy_forks: bool | None = None) -> None:
        """Permanently destroy this microVM (and optionally any child forks created from it)."""
        should_destroy_forks = (
            self.config.destroy_forks_on_cleanup if destroy_forks is None else destroy_forks
        )
        errors: list[tuple[str, Exception]] = []

        if should_destroy_forks:
            remaining_children: list[Ring0HarborEnvironment] = []
            for child in list(self._child_environments):
                child_sid = child.sandbox_id or "<unknown>"
                try:
                    child.destroy(destroy_forks=True)
                except Exception as exc:
                    remaining_children.append(child)
                    errors.append((child_sid, exc))
            self._child_environments = remaining_children

        sid = self.sandbox_id
        if sid is not None:
            try:
                self.client.destroy_sandbox(sid)
            except Ring0Error as exc:
                if exc.status == 404 or exc.code == "not_found":
                    self._sandbox = None
                    self._sandbox_id = None
                else:
                    errors.append((sid, exc))
            except Exception as exc:
                errors.append((sid, exc))
            else:
                self._sandbox = None
                self._sandbox_id = None
        else:
            self._sandbox = None
            self._sandbox_id = None

        if errors:
            if len(errors) == 1:
                raise errors[0][1]
            summary = "; ".join(f"{target}: {err}" for target, err in errors)
            raise RuntimeError(
                f"Failed to destroy {len(errors)} sandbox(es): {summary}"
            ) from errors[0][1]

    # Context managers (sync & async)
    def __enter__(self) -> Ring0HarborEnvironment:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None:
            try:
                self.destroy()
            except Exception as cleanup_exc:
                logger.warning(
                    "Cleanup destroy() failed while handling %s: %s",
                    exc_type.__name__,
                    cleanup_exc,
                )
            return
        self.destroy()

    # Async wrappers for Harbor asyncio runners
    async def astart(self, *, name: str | None = None, idempotency_key: str | None = None) -> Sandbox:
        return await asyncio.to_thread(self.start, name=name, idempotency_key=idempotency_key)

    async def aexec(
        self,
        command: str,
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_secs: int | None = None,
        stdin: str | None = None,
        max_output_bytes: int | None = None,
        freeze_on_failure: bool | None = None,
        freeze_ttl_hours: int | None = None,
    ) -> HarborExecResult:
        return await asyncio.to_thread(
            self.exec,
            command,
            cwd=cwd,
            env=env,
            timeout_secs=timeout_secs,
            stdin=stdin,
            max_output_bytes=max_output_bytes,
            freeze_on_failure=freeze_on_failure,
            freeze_ttl_hours=freeze_ttl_hours,
        )

    async def aupload_file(
        self,
        source: str | pathlib.Path | bytes,
        remote_path: str,
        *,
        mode: int | None = None,
    ) -> int:
        return await asyncio.to_thread(self.upload_file, source, remote_path, mode=mode)

    async def adownload_file(
        self,
        remote_path: str,
        local_path: str | pathlib.Path | None = None,
        *,
        max_bytes: int | None = None,
    ) -> bytes:
        return await asyncio.to_thread(
            self.download_file, remote_path, local_path, max_bytes=max_bytes
        )

    async def afork_checkpoint(
        self,
        *,
        label: str | None = None,
        fork_name: str | None = None,
        mode: str = "live_ram_and_disk",
        network_policy: NetworkPolicy | Mapping[str, Any] | None = None,
        capture_checkpoint: bool = True,
    ) -> HarborCheckpointFork:
        return await asyncio.to_thread(
            self.fork_checkpoint,
            label=label,
            fork_name=fork_name,
            mode=mode,
            network_policy=network_policy,
            capture_checkpoint=capture_checkpoint,
        )

    async def acapture_crash_artifact(
        self,
        *,
        reason: str | None = None,
        exit_code: int | None = None,
        include_ram: bool = True,
        ttl_hours: int | None = None,
    ) -> HarborCrashArtifact:
        return await asyncio.to_thread(
            self.capture_crash_artifact,
            reason=reason,
            exit_code=exit_code,
            include_ram=include_ram,
            ttl_hours=ttl_hours,
        )

    async def astop(self, *, take_final_snapshot: bool = False) -> StopResult:
        return await asyncio.to_thread(self.stop, take_final_snapshot=take_final_snapshot)

    async def adestroy(self, *, destroy_forks: bool | None = None) -> None:
        await asyncio.to_thread(self.destroy, destroy_forks=destroy_forks)

    async def __aenter__(self) -> Ring0HarborEnvironment:
        await self.astart()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None:
            try:
                await self.adestroy()
            except Exception as cleanup_exc:
                logger.warning(
                    "Cleanup adestroy() failed while handling %s: %s",
                    exc_type.__name__,
                    cleanup_exc,
                )
            return
        await self.adestroy()
