# `audren-xyz/examples` — agent handbook

Runnable examples for **Audren** `2.0.0` (program `AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt`). They build against the sibling checkout `../audren`; build its SDK first (`README.md`, "Run them").

Run all four languages before you push:

```bash
(cd typescript && CI=1 npx --yes pnpm@10 install --force && npx --yes pnpm@10 test)
(cd rust && for b in quickstart shielded_transfer spending_card institutional_audit custom_escrow_cpi; do cargo +1.97.1 run --release --bin "$b" || exit 1; done)
(cd swift/quickstart && swift run AudrenQuickstart)
(cd kotlin && gradle run --quiet)
```

- An example is something an integrator copies. Keep it short, let it check its own results, and say in comments only what the reader must know.
- `pnpm install --force` copies a rebuilt SDK into `typescript/node_modules`; without it the examples run against the old copy.
- Made-up chain state comes from `../audren/packages/sdk/test/mock-ledger.mjs`. Do not build raw accounts here, except in `raw-zero-sdk.mjs`, which uses no SDK on purpose.
- New TypeScript files run in `pnpm test` by themselves. Add them to the tables in `README.md`.
- Never commit keys, private RPC URLs or paths of credentials.
