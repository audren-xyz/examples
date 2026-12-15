import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import {
  AudrenWallet,
  CommitmentTree,
  IndexedNullifierTree,
  PermissionProofVerifier,
  USDC_MINT,
  WalletPermissionController,
  computeNullifierKb,
  decodeDepositMemo,
  deriveAssetIdKb,
  digestToBytes,
  encodeDepositMemo,
  verifyMode3ThresholdProof,
  zeroDigestAt,
} from "@audren-xyz/sdk";
import { AudrenWasmProver } from "@audren-xyz/sdk/prover";

const sha256 = (b) => new Uint8Array(createHash("sha256").update(b).digest());
const wasmUrl = new URL("../node_modules/@audren-xyz/sdk/wasm/audren_prover.wasm", import.meta.url);
const wasmBytes = new Uint8Array(readFileSync(fileURLToPath(wasmUrl)));
const prover = await AudrenWasmProver.fromBytes(wasmBytes, true);
const verifierProver = await AudrenWasmProver.fromBytes(wasmBytes, true);

const wallet = AudrenWallet.fromSeed(new Uint8Array(randomBytes(32)));
const usdcAsset = deriveAssetIdKb(USDC_MINT);
const cmTree = new CommitmentTree();
const imt = new IndexedNullifierTree();
for (let i = 0; i < 64; i++) imt.insert(sha256(new Uint8Array([0x21, i])));

const mkNote = (amt) => {
  const dep = encodeDepositMemo(wallet.view.selfSs, new Uint8Array(randomBytes(8)), wallet.view.spendPk, usdcAsset, amt);
  const dec = decodeDepositMemo(wallet.view.selfSs, wallet.view.spendPk, digestToBytes(dep.commitment), dep.memo, [usdcAsset], true);
  const bidx = Number(cmTree.appendBundle(dep.commitment, zeroDigestAt(0), zeroDigestAt(0)));
  return { leafIdx: bidx * 4, eph: dec.eph, amount: amt, blind4: dec.blind4, cm: dep.commitment };
};
const n0 = mkNote(68_000_000_000n); // $68k USDC
const n1 = mkNote(47_000_000_000n); // $47k USDC ($115k total hidden!)
const inputs = () => [
  { eph: n0.eph, amount: n0.amount, blind4: n0.blind4, leafIdx: n0.leafIdx, merkleSiblings: cmTree.path(n0.leafIdx), isDummy: false },
  { eph: n1.eph, amount: n1.amount, blind4: n1.blind4, leafIdx: n1.leafIdx, merkleSiblings: cmTree.path(n1.leafIdx), isDummy: false },
];

const DAY = 86_400;
const T = 1_765_800_000;
const s0 = { slot: 481_823_100n, cmRoot: cmTree.rootBytes().slice(), nfRoot: imt.root().slice() };

const controller = new WalletPermissionController();
const verifier = new PermissionProofVerifier();

// Approve: "Goldman Sachs · >= $100,000 USDC · 30 days · Once daily · 5-min proof validity · Revocable anytime"
const grant = controller.approveGrant({
  recipient: "Goldman Sachs",
  purpose: "Trading eligibility",
  mint: USDC_MINT,
  minAmount: 100_000_000_000n,
  validFromSec: T,
  validUntilSec: T + 30 * DAY,
  cadenceSec: DAY,
  maxUses: 30,
  proofTtlSec: 300,
  singleUse: true,
});
verifier.registerGrant(grant);

const req = verifier.issueRequest({ grantId: grant.grantId, nowSec: T, snapshot: s0 });
const ans = controller.answerRequest({ grantId: grant.grantId, request: req, nowSec: T, prover, spendSk: wallet.spendSk, inputs: inputs(), cmTree, imt, currentSnapshot: s0 });
assert.equal(ans.ok, true);

// Wrong recipient rejected, expired rejected, 1st use accepted, replay rejected, post-spend rejected, revocation stops future checks!
assert.equal(verifier.verifyPresentation({ presentation: ans.presentation, prover: verifierProver, expectedRecipient: "Other Desk", expectedPurpose: "Trading eligibility", nowSec: T + 5, trustedSnapshot: s0 }).code, "recipient_mismatch");
assert.equal(verifier.verifyPresentation({ presentation: ans.presentation, prover: verifierProver, expectedRecipient: "Goldman Sachs", expectedPurpose: "Trading eligibility", nowSec: T + 300, trustedSnapshot: s0 }).code, "proof_expired");
assert.equal(verifier.verifyPresentation({ presentation: ans.presentation, prover: verifierProver, expectedRecipient: "Goldman Sachs", expectedPurpose: "Trading eligibility", nowSec: T + 5, trustedSnapshot: s0 }).ok, true);
assert.equal(verifier.verifyPresentation({ presentation: ans.presentation, prover: verifierProver, expectedRecipient: "Goldman Sachs", expectedPurpose: "Trading eligibility", nowSec: T + 6, trustedSnapshot: s0 }).code, "already_used");

// Spend underlying note -> live IMT verification rejects!
imt.insert(digestToBytes(computeNullifierKb(wallet.view.nk, n0.cm, n0.leafIdx)));
assert.equal(verifyMode3ThresholdProof({ prover: verifierProver, proof: ans.presentation.proof, expectedCmRoot: cmTree.rootBytes(), expectedNfRoot: imt.root() }).ok, false);

// Revoke permission -> future checks immediately rejected!
controller.revokeGrant(grant.grantId, T + 60);
verifier.revokeGrant(grant.grantId, T + 60);
assert.equal(controller.canAnswer({ grantId: grant.grantId, request: verifier.issueRequest({ grantId: grant.grantId, nowSec: T + DAY, snapshot: s0 }), nowSec: T + DAY, currentSnapshot: s0 }).code, "revoked");

// Honest cryptographic boundary:
// Expiration and single-use are enforced by cooperating verifiers, and revocation stops all future
// disclosures immediately. Any already-copied proof remains mathematically verifiable against its
// historical snapshot—which is why Audren uses scoped Proof Permissions instead of sharing a
// permanent viewing key for temporary checks.
console.log(`[proof-permissions] OK — Scoped, expiring (5m), daily (30d), single-use, revocable proof verified (${ans.presentation.proof.proofBytes.length} B WASM proof, 0 Solana txs; boundary: revocation halts future proofs while copied proofs remain checkable against their historical snapshot)`);
