# `audren-xyz/examples` — Agent Handbook

Runnable four-language parity examples for **Audren** (`v1.0.0`, `PROTOCOL_VERSION = 1`, `AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt`).

## Verification Gate

Always run all four languages against sibling `../audren` before pushing:

```bash
(cd rust && for b in quickstart shielded_transfer spending_card institutional_audit custom_escrow_cpi; do cargo +1.97.1 run --release --bin "$b" || exit 1; done)
(cd typescript && CI=1 npx --yes pnpm@10 install && CI=1 npx --yes pnpm@10 test)
(cd swift/quickstart && swift run AudrenQuickstart)
(cd kotlin && gradle run --quiet)
```
