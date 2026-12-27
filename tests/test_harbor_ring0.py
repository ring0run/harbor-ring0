"""Unit tests for harbor-ring0 against a local ThreadingHTTPServer mock of the ring0 API."""

from __future__ import annotations

import asyncio
import base64
import json
import pathlib
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

PACKAGE_ROOT = pathlib.Path(__file__).resolve().parent.parent
SDK_PYTHON_ROOT = PACKAGE_ROOT.parent / "sdk-python"
for candidate in (PACKAGE_ROOT, SDK_PYTHON_ROOT):
    if candidate.is_dir() and str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

from harbor_ring0 import (  # noqa: E402
    Ring0HarborConfig,
    Ring0HarborEnvironment,
    VaultSecretBinding,
    build_safe_yolo_policy,
)
from ring0_sdk import (  # noqa: E402
    ApprovalRule,
    BudgetRule,
    CredentialRule,
    DoomLoopGuard,
    EgressDlpPolicy,
    EgressVcrPolicy,
    GitPushRule,
    KafkaProxyRule,
    L7Rule,
    MongoProxyRule,
    MySqlProxyRule,
    NetworkPolicy,
    PostgresProxyRule,
    RedisProxyRule,
    Ring0Error,
    SshProxyRule,
    UpstreamProxyConfig,
)

VALID_KEY = "ring0_harbor_test_key"


class MockHarborApi:
    def __init__(self) -> None:
        self.requests: list[tuple[str, str, Any]] = []
        self.sandboxes: dict[str, dict[str, Any]] = {}
        self.files: dict[tuple[str, str], bytes] = {}
        self.fail_freeze_status: int | None = None
        self.fail_delete_ids: dict[str, int] = {}
        self.seq = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, status: int, data: Any = None, *, raw: bytes | None = None) -> None:
                if status == 204:
                    self.send_response(204)
                    self.end_headers()
                    return
                if raw is not None:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                encoded = json.dumps(data).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                raw_body = self.rfile.read(length) if length > 0 else b""
                body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                outer.requests.append((method, self.path, body))

                if self.headers.get("Authorization") != f"Bearer {VALID_KEY}":
                    self._send(401, {"error": "unauthorized", "message": "invalid token"})
                    return

                parsed = urllib.parse.urlparse(self.path)
                path = parsed.path

                if method == "POST" and path == "/api/v1/sandboxes":
                    outer.seq += 1
                    sid = f"sbx-harbor-{outer.seq}"
                    sbx = {
                        "id": sid,
                        "name": body.get("name", sid),
                        "size": body.get("size", "small"),
                        "region": body.get("region", "us-east"),
                        "state": "running",
                        "nested_kvm": bool(body.get("nested_kvm", False)),
                        "generation": 1,
                        "node_id": "node-us-east-1",
                        "guest_ip": "198.51.100.44",
                        "ssh_command": f"ring0 ssh {sid}",
                        "preview_base_url": f"https://{sid}-8080.on.ring0.run",
                        "idle_hibernate_secs": body.get("idle_hibernate_secs", 300),
                        "hard_ttl_secs": body.get("hard_ttl_secs", 3600),
                        "last_state_change_unix": 1700000000,
                        "created_at": "2026-01-01T00:00:00Z",
                        "network_policy": body.get("network_policy"),
                    }
                    outer.sandboxes[sid] = sbx
                    self._send(201, sbx)
                    return

                if path.startswith("/api/v1/sandboxes/"):
                    parts = path[len("/api/v1/sandboxes/") :].split("/", 1)
                    sid = parts[0]
                    rest = parts[1] if len(parts) > 1 else ""
                    sbx = outer.sandboxes.get(sid)
                    if sbx is None:
                        self._send(404, {"error": "not_found", "message": sid})
                        return

                    if method == "GET" and rest == "":
                        self._send(200, sbx)
                        return
                    if method == "DELETE" and rest == "":
                        fail_status = outer.fail_delete_ids.get(sid)
                        if fail_status is not None:
                            self._send(
                                fail_status,
                                {"error": "delete_failed", "message": f"failed deleting {sid}"},
                            )
                            return
                        outer.sandboxes.pop(sid, None)
                        self._send(204)
                        return
                    if method == "POST" and rest == "commands":
                        if sbx["state"] != "running":
                            self._send(
                                502,
                                {
                                    "error": "node_rpc_error",
                                    "message": f"sandbox '{sid}' is not running (state: SANDBOX_STATE_{sbx['state'].upper()})",
                                },
                            )
                            return
                        cmd = str(body.get("cmd", ""))
                        if "FAIL_NOW" in cmd:
                            self._send(
                                200,
                                {
                                    "exit_code": 1,
                                    "stdout": "",
                                    "stderr": "assertion failed\n",
                                    "duration_ms": 19,
                                    "truncated": False,
                                    "timed_out": False,
                                },
                            )
                            return
                        self._send(
                            200,
                            {
                                "exit_code": 0,
                                "stdout": f"ok:{cmd}\n",
                                "stderr": "",
                                "duration_ms": 9,
                                "truncated": False,
                                "timed_out": False,
                            },
                        )
                        return
                    if method == "PUT" and rest == "files":
                        if sbx["state"] != "running":
                            self._send(
                                502,
                                {
                                    "error": "node_rpc_error",
                                    "message": f"sandbox '{sid}' is not running (state: SANDBOX_STATE_{sbx['state'].upper()})",
                                },
                            )
                            return
                        remote = str(body["path"])
                        if "content_base64" in body:
                            data = base64.b64decode(body["content_base64"])
                        else:
                            data = str(body.get("content", "")).encode("utf-8")
                        outer.files[(sid, remote)] = data
                        self._send(200, {"path": remote, "bytes_written": len(data)})
                        return
                    if method == "GET" and rest == "files":
                        if sbx["state"] != "running":
                            self._send(
                                502,
                                {
                                    "error": "node_rpc_error",
                                    "message": f"sandbox '{sid}' is not running (state: SANDBOX_STATE_{sbx['state'].upper()})",
                                },
                            )
                            return
                        qs = urllib.parse.parse_qs(parsed.query)
                        remote = qs.get("path", [""])[0]
                        data = outer.files.get((sid, remote))
                        if data is None:
                            self._send(404, {"error": "not_found", "message": remote})
                            return
                        if self.headers.get("Accept") == "application/octet-stream":
                            self._send(200, raw=data)
                        else:
                            self._send(
                                200,
                                {
                                    "path": remote,
                                    "mode": 420,
                                    "size_bytes": len(data),
                                    "content_base64": base64.b64encode(data).decode("ascii"),
                                    "content_utf8": data.decode("utf-8", errors="replace"),
                                },
                            )
                        return
                    if method == "POST" and rest == "checkpoints":
                        if sbx["state"] != "running":
                            self._send(
                                409,
                                {
                                    "error": "failed_precondition",
                                    "message": f"sandbox '{sid}' is not running (state: {sbx['state']})",
                                },
                            )
                            return
                        outer.seq += 1
                        cp_id = f"cp-{outer.seq}"
                        self._send(
                            201,
                            {
                                "checkpoint": {
                                    "id": cp_id,
                                    "org_id": "org-test",
                                    "sandbox_id": sid,
                                    "step_index": outer.seq,
                                    "label": body.get("label", "cp"),
                                    "trigger": body.get("trigger", "manual"),
                                    "includes_ram": bool(body.get("include_ram", True)),
                                    "size_mib": 128,
                                    "created_at": "2026-01-01T00:00:00Z",
                                    "created_at_unix": 1700000100,
                                },
                                "capture_ms": 180,
                                "evicted_checkpoint_ids": [],
                            },
                        )
                        return
                    if method == "POST" and rest == "fork":
                        outer.seq += 1
                        fork_id = f"sbx-fork-{outer.seq}"
                        forked = dict(sbx)
                        forked["id"] = fork_id
                        forked["name"] = body.get("name", fork_id)
                        outer.sandboxes[fork_id] = forked
                        self._send(201, forked)
                        return
                    if method == "POST" and rest == "freeze-debug":
                        if outer.fail_freeze_status is not None:
                            self._send(
                                outer.fail_freeze_status,
                                {
                                    "error": "debug_artifact_quota_exceeded",
                                    "message": "quota exceeded for debug artifacts",
                                },
                            )
                            return
                        outer.seq += 1
                        art_id = f"dbg-{outer.seq}"
                        rcpt_id = f"rcpt-{outer.seq}"
                        self._send(
                            201,
                            {
                                "artifact": {
                                    "id": art_id,
                                    "org_id": "org-test",
                                    "sandbox_id": sid,
                                    "node_id": sbx["node_id"],
                                    "includes_ram": bool(body.get("include_ram", True)),
                                    "size_mib": 256,
                                    "vcpus": 2,
                                    "memory_mib": 4096,
                                    "disk_gib": 40,
                                    "nested_kvm": False,
                                    "failure_reason": body.get("reason", "failure"),
                                    "exit_code": body.get("exit_code"),
                                    "receipt_id": rcpt_id,
                                    "expires_at_unix": 1700172800,
                                    "expired": False,
                                    "console_url": f"https://ring0.run/app/receipts/{rcpt_id}",
                                    "debug_cli": f"ring0 debug {rcpt_id}",
                                    "created_at": "2026-01-01T00:00:00Z",
                                },
                                "receipt": {
                                    "id": rcpt_id,
                                    "sandbox_id": sid,
                                    "org_id": "org-test",
                                    "trigger": "freeze_debug",
                                    "key_id": "k1",
                                    "payload_sha256": "a" * 64,
                                    "issued_at": "2026-01-01T00:00:00Z",
                                    "envelope": {
                                        "payloadType": "application/vnd.ring0.execution-receipt+json;v=1",
                                        "payload": "e30=",
                                        "signatures": [],
                                    },
                                },
                            },
                        )
                        return
                    if method == "POST" and rest == "hibernate":
                        sbx["state"] = "hibernated"
                        self._send(
                            200,
                            {
                                "sandbox": sbx,
                                "snapshot_id": f"snap-hib-{sid}",
                                "snapshot_ms": 390,
                                "local_nvme_mib": 160,
                                "r2_zstd_mib": 0,
                            },
                        )
                        return
                    if method == "POST" and rest == "wake":
                        sbx["state"] = "running"
                        sbx["generation"] = int(sbx["generation"]) + 1
                        self._send(
                            200,
                            {"sandbox": sbx, "wake_ms": 340, "generation": sbx["generation"]},
                        )
                        return
                    if method == "POST" and rest == "stop":
                        sbx["state"] = "stopped"
                        self._send(200, {"sandbox": sbx, "snapshot_id": f"snap-stop-{sid}"})
                        return

                self._send(404, {"error": "not_found", "message": f"{method} {path}"})

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

            def do_PUT(self) -> None:
                self._handle("PUT")

            def do_DELETE(self) -> None:
                self._handle("DELETE")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class TestHarborRing0(unittest.TestCase):
    api: MockHarborApi

    @classmethod
    def setUpClass(cls) -> None:
        cls.api = MockHarborApi()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.api.close()

    def test_build_safe_yolo_policy_with_vault_secrets_and_vcr(self) -> None:
        policy, env_vars = build_safe_yolo_policy(
            outbound="allow",
            allow_domains=["pypi.org"],
            vault_secrets=[
                VaultSecretBinding(
                    secret_name="ANTHROPIC_API_KEY",
                    domain="api.anthropic.com",
                    header_name="x-api-key",
                    methods=("POST",),
                    path_prefix="/v1/",
                )
            ],
            max_llm_spend_usd=1.75,
            vcr_cassette_id="cas-eval-1",
        )
        assert policy is not None
        self.assertEqual(policy.outbound, "allow")
        self.assertEqual(policy.inbound, "ring0-only")
        self.assertEqual(policy.allow_domains, ["pypi.org", "api.anthropic.com"])
        self.assertEqual(len(policy.credentials), 1)
        self.assertEqual(policy.credentials[0].secret_ref, "secret:ANTHROPIC_API_KEY")
        self.assertEqual(env_vars["ANTHROPIC_API_KEY"], "ring0_ph_anthropic_api_key")
        assert policy.doom_loop_guard is not None
        self.assertEqual(policy.doom_loop_guard.max_spend_usd, 1.75)
        assert policy.vcr is not None
        self.assertEqual(policy.vcr.cassette_id, "cas-eval-1")
        self.assertEqual(policy.vcr.mode, "replay")

    def test_full_eval_lifecycle_fork_checkpoint_and_freeze_on_failure(self) -> None:
        cfg = Ring0HarborConfig(
            name="tbench-suite",
            size="small",
            outbound="allow",
            allow_domains=["api.openai.com"],
            vault_secrets=[
                VaultSecretBinding(
                    secret_name="OPENAI_API_KEY",
                    domain="api.openai.com",
                    header_name="Authorization",
                )
            ],
            max_llm_spend_usd=2.5,
            rewind_buffer_size=4,
            freeze_on_failure=True,
        )
        env = Ring0HarborEnvironment(api_url=self.api.base_url, api_key=VALID_KEY, config=cfg)
        sbx = env.start()
        self.assertTrue(sbx.id.startswith("sbx-harbor-"))

        # Upload & download binary + file path roundtrip
        raw_bytes = b"\x00\x01ring0-harbor\xff"
        written = env.upload_file(raw_bytes, "/workspace/fixture.bin")
        self.assertEqual(written, len(raw_bytes))

        with tempfile.TemporaryDirectory() as tmpdir:
            local_out = pathlib.Path(tmpdir) / "nested" / "downloaded.bin"
            downloaded = env.download_file("/workspace/fixture.bin", local_out)
            self.assertEqual(downloaded, raw_bytes)
            self.assertEqual(local_out.read_bytes(), raw_bytes)

            local_in = pathlib.Path(tmpdir) / "script.py"
            local_in.write_text("print('hi')\n", encoding="utf-8")
            self.assertEqual(env.upload_file(local_in, "/workspace/script.py"), 12)

        # Successful command does not freeze
        ok_res = env.exec("python3 /workspace/script.py")
        self.assertTrue(ok_res.ok)
        self.assertIsNone(ok_res.crash_artifact)

        # Fork live RAM checkpoint
        forked = env.fork_checkpoint(label="before-agent", fork_name="tbench-trial-1")
        self.assertIsNotNone(forked.checkpoint_id)
        self.assertTrue(forked.sandbox_id.startswith("sbx-fork-"))

        # Failing command inside forked child automatically freezes Live Crash Artifact
        fail_res = forked.environment.exec("pytest FAIL_NOW")
        self.assertFalse(fail_res.ok)
        self.assertEqual(fail_res.exit_code, 1)
        assert fail_res.crash_artifact is not None
        self.assertTrue(fail_res.crash_artifact.artifact_id.startswith("dbg-"))
        self.assertTrue(fail_res.crash_artifact.receipt_id.startswith("rcpt-"))
        self.assertEqual(len(forked.environment.crash_artifacts), 1)

        # Hibernate + auto-wake + stop + destroy (cleans up child fork too)
        hib = env.hibernate()
        self.assertEqual(hib.sandbox.state, "hibernated")
        post_hib = env.exec("echo awake")
        self.assertTrue(post_hib.ok)
        self.assertEqual(env.sandbox.state, "running")  # type: ignore[union-attr]

        stopped = env.stop(take_final_snapshot=True)
        self.assertEqual(stopped.sandbox.state, "stopped")

        parent_id = env.sandbox_id
        child_id = forked.sandbox_id
        env.destroy()
        self.assertNotIn(parent_id, self.api.sandboxes)
        self.assertNotIn(child_id, self.api.sandboxes)

    def test_async_context_manager(self) -> None:
        async def _run() -> str:
            cfg = Ring0HarborConfig(name="tbench-async", freeze_on_failure=False)
            async with Ring0HarborEnvironment(
                api_url=self.api.base_url, api_key=VALID_KEY, config=cfg
            ) as env:
                assert env.sandbox_id is not None
                sid = env.sandbox_id
                await env.aupload_file(b"hello", "/workspace/a.txt")
                data = await env.adownload_file("/workspace/a.txt")
                self.assertEqual(data, b"hello")
                res = await env.aexec("echo async-ok")
                self.assertTrue(res.ok)
                return sid

        destroyed_sid = asyncio.run(_run())
        self.assertNotIn(destroyed_sid, self.api.sandboxes)

    def test_build_safe_yolo_policy_preserves_all_network_policy_fields(self) -> None:
        import dataclasses

        full_base = NetworkPolicy(
            outbound="allow",
            inbound="ring0-only",
            allow_domains=["api.github.com"],
            credentials=[
                CredentialRule(
                    domain="api.github.com",
                    header_name="Authorization",
                    placeholder="ring0_ph_gh",
                    secret_ref="secret:GH_TOKEN",
                )
            ],
            l7_rules=[L7Rule(action="deny", domain="api.github.com", methods=["DELETE"], path_prefix="/repos/")],
            budgets=[BudgetRule(id="b1", domain="api.openai.com", max_requests=50, window_secs=3600)],
            approvals=[ApprovalRule(id="apr-1", domain="api.github.com", methods=["POST"], path_prefix="/repos/")],
            git_rules=[
                GitPushRule(
                    domain="github.com",
                    repo_prefix="acme/",
                    protected_refs=["refs/heads/main"],
                    require_approval_on_protected=True,
                )
            ],
            postgres_rules=[PostgresProxyRule(upstream_host="pg.internal", mode="read_only")],
            ssh_rules=[SshProxyRule(upstream_host="bastion.internal", upstream_user="deploy")],
            redis_rules=[RedisProxyRule(upstream_host="redis.internal", mode="read_only")],
            mysql_rules=[MySqlProxyRule(upstream_host="mysql.internal", mode="read_only")],
            mongo_rules=[MongoProxyRule(upstream_host="mongo.internal", mode="read_only")],
            kafka_rules=[KafkaProxyRule(upstream_host="kafka.internal", allow_topics=["events"])],
            budget_group_id="grp-eval-1",
            learn_window_secs=120,
            learn_started_unix=1700000000,
            learn_until_unix=1700000120,
            auto_locked_unix=1700000125,
            observed_domains=["api.github.com"],
            doom_loop_guard=DoomLoopGuard(enabled=True, max_spend_usd=5.0, max_repeated_errors=3),
            vcr=EgressVcrPolicy(mode="replay", cassette_id="cas-base", domains=["api.github.com"]),
            dlp=EgressDlpPolicy(enabled=True, action="block", detect_pii=True, canaries=["CANARY_123"]),
            upstream_proxy=UpstreamProxyConfig(url="socks5s://egress.corp.example:1080", username="eval"),
        )

        # Verify every single dataclass field on NetworkPolicy is explicitly exercised
        for f in dataclasses.fields(NetworkPolicy):
            val = getattr(full_base, f.name)
            self.assertIsNotNone(val, f"test fixture must populate NetworkPolicy.{f.name}")

        built, env_vars = build_safe_yolo_policy(
            base_policy=full_base,
            allow_domains=["pypi.org"],
            vault_secrets=[
                VaultSecretBinding(secret_name="ANTHROPIC_API_KEY", domain="api.anthropic.com")
            ],
        )
        self.assertEqual(built.outbound, "allow")
        self.assertEqual(built.allow_domains, ["api.github.com", "pypi.org", "api.anthropic.com"])
        self.assertEqual(len(built.credentials), 2)
        self.assertEqual(env_vars["ANTHROPIC_API_KEY"], "ring0_ph_anthropic_api_key")
        self.assertEqual(built.l7_rules, full_base.l7_rules)
        self.assertEqual(built.budgets, full_base.budgets)
        self.assertEqual(built.approvals, full_base.approvals)
        self.assertEqual(built.git_rules, full_base.git_rules)
        self.assertEqual(built.postgres_rules, full_base.postgres_rules)
        self.assertEqual(built.ssh_rules, full_base.ssh_rules)
        self.assertEqual(built.redis_rules, full_base.redis_rules)
        self.assertEqual(built.mysql_rules, full_base.mysql_rules)
        self.assertEqual(built.mongo_rules, full_base.mongo_rules)
        self.assertEqual(built.kafka_rules, full_base.kafka_rules)
        self.assertEqual(built.budget_group_id, "grp-eval-1")
        self.assertEqual(built.learn_window_secs, 120)
        self.assertEqual(built.learn_started_unix, 1700000000)
        self.assertEqual(built.learn_until_unix, 1700000120)
        self.assertEqual(built.auto_locked_unix, 1700000125)
        self.assertEqual(built.observed_domains, ["api.github.com"])
        self.assertEqual(built.dlp, full_base.dlp)
        self.assertEqual(built.upstream_proxy, full_base.upstream_proxy)
        self.assertEqual(built.doom_loop_guard, full_base.doom_loop_guard)
        self.assertEqual(built.vcr, full_base.vcr)

        # Also verify dict/Mapping base_policy preserves all fields
        dict_built, _ = build_safe_yolo_policy(base_policy=full_base.to_dict())
        self.assertEqual(dict_built.to_dict(), full_base.to_dict())

    def test_default_outbound_behavior_and_conflict_validation(self) -> None:
        # 1. Empty config fails closed with explicit outbound="deny"
        empty_cfg = Ring0HarborConfig(name="empty-closed")
        self.assertIsNone(empty_cfg.outbound)
        env_closed = Ring0HarborEnvironment(
            api_url=self.api.base_url, api_key=VALID_KEY, config=empty_cfg
        )
        sbx_closed = env_closed.start()
        try:
            self.assertEqual(sbx_closed.network_policy.outbound, "deny")  # type: ignore[union-attr]
        finally:
            env_closed.destroy()

        # 2. allow_domains without explicit outbound infers outbound="allow"
        domains_cfg = Ring0HarborConfig(name="domains-inferred", allow_domains=["pypi.org"])
        env_domains = Ring0HarborEnvironment(
            api_url=self.api.base_url, api_key=VALID_KEY, config=domains_cfg
        )
        sbx_domains = env_domains.start()
        try:
            self.assertEqual(sbx_domains.network_policy.outbound, "allow")  # type: ignore[union-attr]
            self.assertEqual(sbx_domains.network_policy.allow_domains, ["pypi.org"])  # type: ignore[union-attr]
        finally:
            env_domains.destroy()

        # 3. vault_secrets without explicit outbound infers outbound="allow"
        vault_pol, _ = build_safe_yolo_policy(
            vault_secrets=[VaultSecretBinding(secret_name="OPENAI_API_KEY", domain="api.openai.com")]
        )
        self.assertEqual(vault_pol.outbound, "allow")
        self.assertEqual(vault_pol.allow_domains, ["api.openai.com"])

        # 4. base network_policy outbound="allow" is preserved (not overwritten by default deny)
        base_pol_cfg = Ring0HarborConfig(
            name="base-allow",
            network_policy=NetworkPolicy(
                outbound="allow",
                allow_domains=["api.github.com"],
                approvals=[ApprovalRule(id="a1", domain="api.github.com", methods=["POST"])],
            ),
        )
        env_base = Ring0HarborEnvironment(
            api_url=self.api.base_url, api_key=VALID_KEY, config=base_pol_cfg
        )
        sbx_base = env_base.start()
        try:
            self.assertEqual(sbx_base.network_policy.outbound, "allow")  # type: ignore[union-attr]
            self.assertEqual(len(sbx_base.network_policy.approvals), 1)  # type: ignore[union-attr]
        finally:
            env_base.destroy()

        # 5. Explicit outbound="deny" combined with allow_domains or vault_secrets raises ValueError
        with self.assertRaises(ValueError):
            build_safe_yolo_policy(outbound="deny", allow_domains=["pypi.org"])
        with self.assertRaises(ValueError):
            build_safe_yolo_policy(
                outbound="deny",
                vault_secrets=[VaultSecretBinding(secret_name="OPENAI_API_KEY", domain="api.openai.com")],
            )

    def test_exec_preserves_result_when_crash_artifact_freeze_fails(self) -> None:
        cfg = Ring0HarborConfig(name="freeze-best-effort", freeze_on_failure=True)
        env = Ring0HarborEnvironment(api_url=self.api.base_url, api_key=VALID_KEY, config=cfg)
        env.start()
        try:
            self.api.fail_freeze_status = 429
            res = env.exec("pytest FAIL_NOW")
            self.assertFalse(res.ok)
            self.assertEqual(res.exit_code, 1)
            self.assertEqual(res.stderr, "assertion failed\n")
            self.assertIsNone(res.crash_artifact)
            self.assertIsNotNone(res.crash_artifact_error)
            self.assertIn("debug_artifact_quota_exceeded", res.crash_artifact_error or "")

            # Direct calls to capture_crash_artifact still raise
            with self.assertRaises(Ring0Error) as ctx:
                env.capture_crash_artifact(reason="manual")
            self.assertEqual(ctx.exception.status, 429)
        finally:
            self.api.fail_freeze_status = None
            env.destroy()

    def test_destroy_best_effort_handles_404_and_transient_child_failures(self) -> None:
        cfg = Ring0HarborConfig(name="destroy-best-effort", freeze_on_failure=False)
        env = Ring0HarborEnvironment(api_url=self.api.base_url, api_key=VALID_KEY, config=cfg)
        env.start()
        fork_gone = env.fork_checkpoint(label="gone", fork_name="fork-gone")
        fork_fail = env.fork_checkpoint(label="fail", fork_name="fork-fail")
        fork_ok = env.fork_checkpoint(label="ok", fork_name="fork-ok")
        parent_id = env.sandbox_id
        assert parent_id is not None

        # Simulate fork_gone already deleted out-of-band (404) and fork_fail returning 500
        self.api.sandboxes.pop(fork_gone.sandbox_id, None)
        self.api.fail_delete_ids[fork_fail.sandbox_id] = 500

        try:
            with self.assertRaises(Ring0Error):
                env.destroy()

            # Both fork_ok and parent must still have been destroyed despite fork_gone (404) and fork_fail (500)
            self.assertNotIn(parent_id, self.api.sandboxes)
            self.assertNotIn(fork_ok.sandbox_id, self.api.sandboxes)
            self.assertIsNone(env.sandbox_id)
            # Only fork_fail remains for retry
            self.assertEqual([c.sandbox_id for c in env._child_environments], [fork_fail.sandbox_id])

            # Retry after transient error clears finishes cleanly
            self.api.fail_delete_ids.pop(fork_fail.sandbox_id, None)
            env.destroy()
            self.assertNotIn(fork_fail.sandbox_id, self.api.sandboxes)
            self.assertEqual(env._child_environments, [])
        finally:
            self.api.fail_delete_ids.clear()

        # Context manager __exit__ preserves original evaluation exception if destroy() fails
        env2 = Ring0HarborEnvironment(api_url=self.api.base_url, api_key=VALID_KEY, config=cfg)
        with self.assertRaisesRegex(RuntimeError, "original eval crash"):
            with env2:
                assert env2.sandbox_id is not None
                self.api.fail_delete_ids[env2.sandbox_id] = 500
                raise RuntimeError("original eval crash")
        self.api.fail_delete_ids.clear()
        env2.destroy()

    def test_standalone_ci_installs_package_dependency(self) -> None:
        ci_text = (PACKAGE_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("pip install", ci_text)
        self.assertLess(ci_text.index("pip install"), ci_text.index("unittest discover"))

    def test_network_policy_default_outbound_does_not_disable_lockdown(self) -> None:
        # 1. NetworkPolicy(git_rules=...) with allow_domains must infer outbound="allow", not "open"
        pol_allow, _ = build_safe_yolo_policy(
            allow_domains=["api.anthropic.com"],
            base_policy=NetworkPolicy(
                git_rules=[GitPushRule(domain="github.com", repo_prefix="acme/")]
            ),
        )
        self.assertEqual(pol_allow.outbound, "allow")
        self.assertEqual(pol_allow.allow_domains, ["api.anthropic.com"])
        self.assertEqual(len(pol_allow.git_rules), 1)

        # 2. NetworkPolicy(dlp=...) without allow_domains must fail closed with outbound="deny"
        pol_deny, _ = build_safe_yolo_policy(
            base_policy=NetworkPolicy(dlp=EgressDlpPolicy(enabled=True, action="block"))
        )
        self.assertEqual(pol_deny.outbound, "deny")
        self.assertEqual(pol_deny.allow_domains, [])

        # 3. Bare NetworkPolicy() fails closed to "deny" unless outbound="open" is explicitly requested
        bare_pol, _ = build_safe_yolo_policy(base_policy=NetworkPolicy())
        self.assertEqual(bare_pol.outbound, "deny")

        explicit_open, _ = build_safe_yolo_policy(outbound="open", base_policy=NetworkPolicy())
        self.assertEqual(explicit_open.outbound, "open")

        # 4. Mapping with outbound="open" combined with allow_domains without explicit outbound="open" raises ValueError
        with self.assertRaises(ValueError):
            build_safe_yolo_policy(
                allow_domains=["api.anthropic.com"],
                base_policy={"outbound": "open"},
            )

        # 5. Explicit outbound="open" with allow_domains is permitted when explicitly requested
        explicit_open_with_domains, _ = build_safe_yolo_policy(
            outbound="open",
            allow_domains=["api.anthropic.com"],
        )
        self.assertEqual(explicit_open_with_domains.outbound, "open")

    def test_auto_wake_recovers_from_server_side_idle_hibernation(self) -> None:
        cfg = Ring0HarborConfig(name="server-idle-hib", freeze_on_failure=False, auto_wake=True)
        env = Ring0HarborEnvironment(api_url=self.api.base_url, api_key=VALID_KEY, config=cfg)
        sbx = env.start()
        try:
            # Server-side idle hibernation happens out-of-band without updating env._sandbox
            self.api.sandboxes[sbx.id]["state"] = "hibernated"
            self.assertEqual(env.sandbox.state, "running")  # type: ignore[union-attr]

            # exec auto-wakes and succeeds
            res = env.exec("echo recovered")
            self.assertTrue(res.ok)
            self.assertEqual(env.sandbox.state, "running")  # type: ignore[union-attr]

            # upload_file auto-wakes after another out-of-band hibernation
            self.api.sandboxes[sbx.id]["state"] = "hibernated"
            written = env.upload_file(b"data", "/workspace/hib.txt")
            self.assertEqual(written, 4)
            self.assertEqual(env.sandbox.state, "running")  # type: ignore[union-attr]

            # download_file auto-wakes after another out-of-band hibernation
            self.api.sandboxes[sbx.id]["state"] = "hibernated"
            raw = env.download_file("/workspace/hib.txt")
            self.assertEqual(raw, b"data")
            self.assertEqual(env.sandbox.state, "running")  # type: ignore[union-attr]

            # fork_checkpoint auto-wakes after another out-of-band hibernation
            self.api.sandboxes[sbx.id]["state"] = "hibernated"
            forked = env.fork_checkpoint(label="after-hib")
            self.assertIsNotNone(forked.checkpoint_id)
            self.assertEqual(env.sandbox.state, "running")  # type: ignore[union-attr]

            # If sandbox is stopped (not hibernated), auto_wake does NOT wake or mask the error
            self.api.sandboxes[sbx.id]["state"] = "stopped"
            with self.assertRaises(Ring0Error):
                env.exec("echo should-fail")
        finally:
            env.destroy()


if __name__ == "__main__":
    unittest.main()
