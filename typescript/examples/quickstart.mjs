import fs from "node:fs";
import path from "node:path";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import {
  AudrenWallet, CommitmentTree, SW_MODE, WSOL_MINT,
  computeExitCtxHash, decodeDepositMemo, deriveAssetIdKb, digestToBytes, encodeDepositMemo, zeroDigestAt,
} from "@audren-xyz/sdk";
import { AudrenWasmProver } from "@audren-xyz/sdk/prover";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const wasm = fs.readFileSync(path.resolve(__dirname, "../../../audren/packages/sdk/wasm/audren_prover.wasm"));
const prover = await AudrenWasmProver.fromBytes(wasm, true);
const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(1));
const bob = AudrenWallet.fromSeed(new Uint8Array(32).fill(2));
const wsol = deriveAssetIdKb(WSOL_MINT);
const dep = encodeDepositMemo(alice.view.selfSs, new Uint8Array(8).fill(3), alice.view.spendPk, wsol, 2_000_000_000n);
const dec = decodeDepositMemo(alice.view.selfSs, alice.view.spendPk, digestToBytes(dep.commitment), dep.memo, [wsol], true);
assert.ok(dec);
const tree = new CommitmentTree();
tree.appendBundle(dep.commitment, zeroDigestAt(0), zeroDigestAt(0));
const res = prover.prove({
  mode: SW_MODE.SW128_DB, spendSk: alice.spendSk, txAssetId: wsol, cmRoot: tree.root(),
  inputs: [
    { eph: dec.eph, amount: dec.amount, blind4: dec.blind4, leafIdx: 0, merkleSiblings: tree.path(0), isDummy: false },
    { eph: zeroDigestAt(0), amount: 0n, blind4: new Uint32Array([1, 1, 1, 1]), leafIdx: 0, merkleSiblings: [], isDummy: true },
  ],
  outputs: [
    { recipientPk: bob.view.spendPk, amount: 1_500_000_000n, blind: alice.view.spendPk },
    { recipientPk: alice.view.spendPk, amount: 500_000_000n, blind: bob.view.spendPk },
    { recipientPk: zeroDigestAt(0), amount: 0n, blind: zeroDigestAt(0) },
  ],
  pubOut: 0n, fee: 0n, ctxHash: computeExitCtxHash(WSOL_MINT, false),
});
assert.equal(prover.verify(res.proofBytes, res.pubInputsBytes, SW_MODE.SW128_DB), true);
console.log(`[quickstart] OK — aud1=${alice.view.compactAddress.slice(0, 22)}... proof=${res.proofBytes.length} B in ${res.proveMs.toFixed(1)} ms (0 B setup)`);
