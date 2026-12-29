import assert from "node:assert/strict";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import {
  ASSET_KIND,
  AudrenWallet,
  DEFAULT_PROGRAM_ID,
  ImtClient,
  PermissionProofVerifier,
  RedundantForestClient,
  USDC_MINT,
  WalletPermissionController,
  computeForestSnapshotHash,
  deriveAssetId,
  digestToBytes,
  hashNullifier,
  maspPoolPda,
  sealSelfBackupRandom,
} from "@audren-xyz/sdk";
import { AudrenWasmProver } from "@audren-xyz/sdk/prover";

const wasmPath = fileURLToPath(new URL("../../../audren/packages/sdk/wasm/audren_prover.wasm", import.meta.url));
const prover = await AudrenWasmProver.fromBytes(new Uint8Array(fs.readFileSync(wasmPath)));

const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x45));
const usdcAsset = deriveAssetId(USDC_MINT);
const noteAmt = 150_000_000_000n;
const sb = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, noteAmt, usdcAsset);
const forest = new RedundantForestClient();
const gpos = forest.append(sb.cm);
const imt = new ImtClient();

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

// The token's on-chain vault, because an asset id is too short to identify a mint. With an RPC:
// `await readAssetVaults(rpc, { mints: [USDC_MINT] })`.
const assetVaults = [{ epoch: 0, assetId: usdcAsset, assetKind: ASSET_KIND.SPL_TOKEN, mintKey: USDC_MINT }];

const now = 1_780_000_000;
const controller = new WalletPermissionController();
const verifier = new PermissionProofVerifier();
const grant = controller.approveGrant({
  cluster: "mainnet-beta",
  programId: DEFAULT_PROGRAM_ID,
  poolPda: maspPoolPda(DEFAULT_PROGRAM_ID, 0).address,
  epoch: 0,
  recipient: "Institutional Desk",
  purpose: "Trading eligibility",
  mint: USDC_MINT,
  minAmount: 100_000_000_000n,
  validFromSec: now,
  validUntilSec: now + 30 * 86_400,
  cadenceSec: 86_400,
  maxUses: 30,
  proofTtlSec: 300,
  snapshotKind: "live",
  singleUse: true,
});
// The relying party states the terms it requires; a grant naming another program, pool, token, recipient or a
// lower threshold is refused here, before any proof is looked at.
verifier.registerGrant(grant, {
  cluster: "mainnet-beta",
  programId: DEFAULT_PROGRAM_ID,
  mint: USDC_MINT,
  minAmount: 100_000_000_000n,
  recipient: "Institutional Desk",
  purpose: "Trading eligibility",
});
assert.throws(
  () => new PermissionProofVerifier().registerGrant({ ...grant, minAmount: 1n }, { mint: USDC_MINT, minAmount: 100_000_000_000n, recipient: "Institutional Desk" }),
  /below the required minimum/,
);

const req = verifier.issueRequest({ grantId: grant.grantId, snapshot, nowSec: now });
const ans = controller.answerRequest({
  prover,
  grantId: grant.grantId,
  request: req,
  forestRoots: roots,
  forestBasePos: bp,
  imt,
  in1: forest.witnessFor(alice.spendSk, alice.nk, sb.rho, noteAmt, usdcAsset, gpos),
  // Slot expiry stays within the grant's proof lifetime (300 s, at most 5 slots per second).
  expiresAtSlot: snapshot.slot + 900n,
  scopeId: 1,
  nowSec: now,
});
assert.equal(ans.ok, true);
const presentation = ans.presentation;

const ok = verifier.verifyPresentation({
  prover,
  presentation,
  forestRoots: roots,
  forestBasePos: bp,
  expectedRecipient: "Institutional Desk",
  expectedPurpose: "Trading eligibility",
  trustedSnapshot: snapshot, latestSlot: snapshot.slot,
  assetVaults,
  nowSec: now + 5,
});
assert.equal(ok.ok, true);

const replay = verifier.verifyPresentation({
  prover,
  presentation,
  forestRoots: roots,
  forestBasePos: bp,
  expectedRecipient: "Institutional Desk",
  expectedPurpose: "Trading eligibility",
  trustedSnapshot: snapshot, latestSlot: snapshot.slot,
  assetVaults,
  nowSec: now + 6,
});
assert.equal(replay.ok, false);

const wrongRecip = verifier.verifyPresentation({
  prover,
  presentation,
  forestRoots: roots,
  forestBasePos: bp,
  expectedRecipient: "Other Desk",
  expectedPurpose: "Trading eligibility",
  trustedSnapshot: snapshot, latestSlot: snapshot.slot,
  assetVaults,
  nowSec: now + 5,
});
assert.equal(wrongRecip.ok, false);

controller.revokeGrant(grant.grantId, now + 10);
verifier.revokeGrant(grant.grantId, now + 10);
const postRevokeReq = verifier.issueRequest({ grantId: grant.grantId, snapshot, nowSec: now + 11 });
const postRevokeAns = controller.answerRequest({
  prover,
  grantId: grant.grantId,
  request: postRevokeReq,
  forestRoots: roots,
  forestBasePos: bp,
  imt,
  in1: forest.witnessFor(alice.spendSk, alice.nk, sb.rho, noteAmt, usdcAsset, gpos),
  // Slot expiry stays within the grant's proof lifetime (300 s, at most 5 slots per second).
  expiresAtSlot: snapshot.slot + 900n,
  scopeId: 1,
  nowSec: now + 11,
});
assert.equal(postRevokeAns.ok, false);
assert.equal(postRevokeAns.code, "revoked");

console.log(
  `[proof-permissions] OK — Scoped Zero-TX Permission (${presentation.proof.proofBytes.length} B): accepted once, replay/wrong-recipient/revoked rejected`,
);
