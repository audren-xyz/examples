/**
 * Reads the pool from any Solana RPC, checks it, and finds a wallet's notes: with the seed, and with a viewing key that
 * cannot spend. No indexer and no gateway. In your app, pass `new SolanaRpcClient(url)` instead of the RPC made up here.
 */
import assert from "node:assert/strict";
import {
  AudrenLedgerState,
  AudrenWallet,
  MEMO_FLAG,
  USDC_MINT,
  deriveAssetId,
  deriveNativeSolAssetId,
  scanLedgerWithFvk,
  sealSelfBackupRandom,
} from "@audren-xyz/sdk";
import { buildMockLedgerAccounts } from "../../../audren/packages/sdk/test/mock-ledger.mjs";

const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x52));
const deposits = [
  sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 1_500_000_000n, deriveNativeSolAssetId()),
  sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 250_000_000n, deriveAssetId(USDC_MINT, 6)),
];
const { accounts } = buildMockLedgerAccounts({
  leaves: deposits.map((d) => d.cm),
  memos: deposits.map((d, globalPos) => ({ globalPos, flags: MEMO_FLAG.DEPOSIT_SB, viewTag: d.viewTag, payload: d.backup55 })),
});
const rpc = {
  getAccountInfo: async (key) => accounts.get(key) ?? null,
  getMultipleAccountsRich: async (keys) => keys.map((key) => accounts.get(key) ?? null),
};

const ledger = await AudrenLedgerState.syncFromRpc(rpc);
const amounts = (scan) => scan.unspent.map((note) => note.amount);
assert.deepEqual(amounts(alice.recoverFromLedger(ledger)), [1_500_000_000n, 250_000_000n]);
assert.deepEqual(amounts(scanLedgerWithFvk(alice.exportFvk(), ledger)), [1_500_000_000n, 250_000_000n]);

// One changed byte in a page no longer matches the roots in the pool account.
const page = [...accounts.values()].find((acc) => String.fromCharCode(...acc.data.subarray(0, 8)) === "AUDRLFP2");
page.data[70] ^= 1;
await assert.rejects(AudrenLedgerState.syncFromRpc(rpc));

console.log("[gma-scanner] OK: 2 notes found with the seed and with the viewing key, a changed page refused");
