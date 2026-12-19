import assert from "node:assert/strict";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import {
  AudrenWallet,
  DEFAULT_PROGRAM_ID,
  ImtClient,
  RedundantForestClient,
  USDC_MINT,
  computeForestSnapshotHash,
  createPaymentReceipt,
  createSelectiveDisclosureBundle,
  deriveAssetId,
  digestToBytes,
  generateMode3ThresholdProof,
  hashNullifier,
  sealSelfBackupRandom,
  sha256Slices,
  verifyMode3ThresholdProof,
  verifyPaymentReceipt,
  verifySelectiveDisclosureBundle,
} from "@audren-xyz/sdk";
import { AudrenWasmProver } from "@audren-xyz/sdk/prover";

const wasmPath = fileURLToPath(new URL("../../../audren/packages/sdk/wasm/audren_prover.wasm", import.meta.url));
const prover = await AudrenWasmProver.fromBytes(new Uint8Array(fs.readFileSync(wasmPath)));

const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x41));
const usdcAsset = deriveAssetId(USDC_MINT);
const noteAmt = 150_000_000_000n; // 150,000 USDC
const sb = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, noteAmt, usdcAsset);

const forest = new RedundantForestClient();
const gpos = forest.append(sb.cm);
const imt = new ImtClient();

// Mode 1: Portable Payment Receipt + Multi-TX Selective Disclosure Bundle (0 viewing keys!)
const receipt = createPaymentReceipt({
  epoch: 0,
  globalPos: gpos,
  ownerPk: alice.ownerPk,
  rho: sb.rho,
  amount: noteAmt,
  mint: USDC_MINT,
});
assert.equal(verifyPaymentReceipt(receipt, { onChainLeafCm: digestToBytes(sb.cm) }).ok, true);
assert.equal(verifyPaymentReceipt(receipt, { onChainLeafCm: new Uint8Array(32) }).ok, false);

const sb2 = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 50_000_000_000n, usdcAsset);
const gpos2 = forest.append(sb2.cm);
const receipt2 = createPaymentReceipt({
  epoch: 0,
  globalPos: gpos2,
  ownerPk: alice.ownerPk,
  rho: sb2.rho,
  amount: 50_000_000_000n,
  mint: USDC_MINT,
});
const auditLedger = { epoch: 0, leaves: [sb.cm, sb2.cm], memos: [], mails: [] };
const bundle = createSelectiveDisclosureBundle({ label: "Vendor Invoices Q4", receipts: [receipt, receipt2] });
const bundleCheck = verifySelectiveDisclosureBundle(bundle, { ledger: auditLedger });
assert.equal(bundleCheck.ok, true);
assert.equal(bundleCheck.verifiedCount, 2);
assert.equal(bundleCheck.totalsByMint[USDC_MINT], 200_000_000_000n);
assert.equal(
  verifySelectiveDisclosureBundle(
    createSelectiveDisclosureBundle({ label: "Dup", receipts: [receipt, receipt] }),
    { ledger: auditLedger },
  ).ok,
  false,
);

// Mode 3: Zero-TX Threshold Proof of Holdings (>= 100,000 USDC, exact balance stays hidden!)
const nf1 = digestToBytes(hashNullifier(alice.nk, sb.rho, gpos));
const shard1 = nf1[0];
const roots = forest.forestRoots();
const bp = forest.forestBasePos();
const snapshot = {
  slot: 100n,
  epoch: 0,
  forestSeq: forest.nextSeq,
  forestHash: computeForestSnapshotHash(roots, bp),
  imtShards: [{ shardId: shard1, nextIdx: imt.shards[shard1].nextIdx(), root: imt.shards[shard1].root() }],
};
const proof = generateMode3ThresholdProof({
  prover,
  programId: DEFAULT_PROGRAM_ID,
  epoch: 0,
  forestRoots: roots,
  forestBasePos: bp,
  imt,
  in1: forest.witnessFor(alice.spendSk, alice.nk, sb.rho, noteAmt, usdcAsset, gpos),
  threshold: 100_000_000_000n,
  expiresAtSlot: 10_000n,
  verifierId: sha256Slices(new TextEncoder().encode("exchange.example")),
  scopeId: 1,
  challenge: sha256Slices(new TextEncoder().encode("holdings-challenge-1")),
});
assert.equal(
  verifyMode3ThresholdProof({
    prover,
    proof,
    forestRoots: roots,
    forestBasePos: bp,
    snapshot,
    currentSlot: 100n,
  }).ok,
  true,
);

// After spending the note, verifying against updated IMT MUST FAIL!
imt.insert(nf1);
const postSpendSnap = {
  ...snapshot,
  slot: 101n,
  imtShards: [{ shardId: shard1, nextIdx: imt.shards[shard1].nextIdx(), root: imt.shards[shard1].root() }],
};
assert.equal(
  verifyMode3ThresholdProof({
    prover,
    proof,
    forestRoots: roots,
    forestBasePos: bp,
    snapshot: postSpendSnap,
    currentSlot: 101n,
  }).ok,
  false,
);
console.log(`[holdings-proof] OK — Mode 1 receipt + Mode 3 unspent proof (${proof.proofBytes.length} B, 0 TXs; post-spend rejected)`);
