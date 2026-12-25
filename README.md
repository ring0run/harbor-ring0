# `harbor-ring0`

Official **Harbor** and **Terminal-Bench** Python evaluation sandbox provider backed by [`ring0.run`](https://ring0.run) bare-metal Linux microVMs (`ring0-sdk`).

Provides hardware-isolated benchmark execution with host-enforced Safe YOLO network lockdown, sub-second live RAM checkpoint forks (`fork_checkpoint`), Host-Gateway VCR cassette replay, real-dollar LLM spend caps, and automatic `freeze_on_failure` Live Crash Artifacts with signed execution receipts.

To provision microVMs, set `RING0_API_KEY` from a subscribed Ring0 organization.

## Installation

```bash
pip install harbor-ring0
```

## Quick Start

```python
import os
from harbor_ring0 import (
    Ring0HarborConfig,
    Ring0HarborEnvironment,
    VaultSecretBinding,
)

config = Ring0HarborConfig(
    name="tbench-task-42",
    size="small",
    outbound="allow",
    allow_domains=["api.anthropic.com"],
    vault_secrets=[
        VaultSecretBinding(
            secret_name="ANTHROPIC_API_KEY",
            domain="api.anthropic.com",
            header_name="x-api-key",
        )
    ],
    max_llm_spend_usd=2.0,
    rewind_buffer_size=8,
    freeze_on_failure=True,
)

with Ring0HarborEnvironment(api_key=os.environ["RING0_API_KEY"], config=config) as env:
    env.upload_file(b"print('hello')\n", "/workspace/check.py")
    setup_res = env.exec("python3 /workspace/check.py")
    assert setup_res.ok

    # Branch a warmed RAM+disk checkpoint for parallel agent evaluations
    branch = env.fork_checkpoint(label="post-setup", fork_name="tbench-trial-a")
    trial_res = branch.environment.exec("pytest -q")
    if not trial_res.ok and trial_res.crash_artifact is not None:
        print("Frozen receipt:", trial_res.crash_artifact.receipt_id)
```

## Async Usage (Harbor Async Runner)

Every lifecycle method has an async counterpart (`astart`, `aexec`, `aupload_file`, `adownload_file`, `afork_checkpoint`, `acapture_crash_artifact`, `astop`, `adestroy`) and supports `async with Ring0HarborEnvironment(...) as env:`.

## Development

```bash
python3 -m unittest discover -s tests -v
```
