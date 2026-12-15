import assert from "node:assert/strict";
import { AudrenWallet, CommitmentTree, GmaLedgerState, IndexedNullifierTree, PAGE_HDR_LEN, PAGE_LEN, POOL_LEN, POOL_OFF, WSOL_MINT, deriveAssetIdKb, digestToBytes, encodeDepositMemo, zeroDigestAt } from "@audren-xyz/sdk";

const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0xaa));
const wsol = deriveAssetIdKb(WSOL_MINT);
const dep = encodeDepositMemo(alice.view.selfSs, new Uint8Array(8).fill(5), alice.view.spendPk, wsol, 3_000_000_000n);
const cmTree = new CommitmentTree();
cmTree.appendBundle(dep.commitment, zeroDigestAt(0), zeroDigestAt(0));
const imt = new IndexedNullifierTree();

const pool = new Uint8Array(POOL_LEN);
pool.set(new TextEncoder().encode("AUDRPOOL"), 0);
new DataView(pool.buffer).setBigUint64(POOL_OFF.NEXT_BUNDLE, 1n, true);
pool.set(cmTree.rootBytes(), POOL_OFF.CM_ROOT);
pool.set(imt.root(), POOL_OFF.NF_ROOT);

const lp0 = new Uint8Array(PAGE_LEN);
lp0.set(new TextEncoder().encode("AUDRLEDG"), 0);
const dv = new DataView(lp0.buffer);
dv.setUint16(PAGE_HDR_LEN, 54, true);
lp0[PAGE_HDR_LEN + 2] = 1;
lp0.set(digestToBytes(dep.commitment), PAGE_HDR_LEN + 3);
lp0.set(dep.memo, PAGE_HDR_LEN + 35);
dv.setUint32(12, PAGE_HDR_LEN + 56, true);

const kp0 = new Uint8Array(PAGE_LEN);
kp0.set(new TextEncoder().encode("AUDRKEMP"), 0);
new DataView(kp0.buffer).setUint32(12, PAGE_HDR_LEN, true);

const gma = GmaLedgerState.fromPagesVerified(pool, [lp0], [kp0]);
const { unspent } = alice.view.recoverFromGma(gma, [wsol]);
assert.equal(unspent.length, 1);
assert.equal(unspent[0].amount, 3_000_000_000n);
console.log(`[gma-scanner] OK — zero-indexer gMA recovered ${unspent[0].amount} lamports from CompactLedgerPage #0`);
