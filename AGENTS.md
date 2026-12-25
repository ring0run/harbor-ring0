# AGENTS.md

Official Harbor and Terminal-Bench Python eval sandbox provider (`harbor-ring0`) backed by `ring0-sdk` bare-metal Linux microVMs.

## Canonical Reference
- Concise index: https://ring0.run/llms.txt
- Full platform reference: https://ring0.run/llms-full.txt
- Human and interactive docs: https://ring0.run/docs

## Environment
- Required: `RING0_API_KEY`

## Local Verification
```bash
python3 -m unittest discover -s tests -v
```

## Conventions
- Keep dependencies minimal (`ring0-sdk` only; Python 3.10+ stdlib everywhere else).
- Never pass plaintext secrets into guest `env_vars`; bind org Vault secrets via `VaultSecretBinding` (`secret:<NAME>`).
- Never use em dashes in copy, comments, docs, or tests.
