# Audren Examples — Agent Handbook

Four-language parity showcase (`Rust`, `TypeScript`, `Swift`, `Kotlin`) targeting **Audren `v1.0.0`** (`PROTOCOL_VERSION = 1`).

## Rules

- Keep all four language examples aligned with `v1.0.0` (`audren-client@1.0.0`, sibling `audren/packages/sdk` matching published `@audren-xyz/sdk@1.10.7`, `AudrenSDK`, `xyz.audren:audren-sdk-kotlin:1.0.0`).
- Verify EVERY example empirically (all 5 Rust binaries, all 12 TypeScript scripts, Swift `AudrenQuickstart`, Kotlin `QuickstartKt`) before committing.
- Never hardcode private RPC URLs, funded keypairs, or external credentials.
