import assert from "node:assert/strict";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import {
  AudrenWallet,
  DEFAULT_PROGRAM_ID,
  ASSET_KIND,
  ASSET_VAULT_SIZE,
  ImtClient,
  LEAF_PAGE_HDR,
  LEAF_PAGE_SIZE,
  MAGIC,
  RedundantForestClient,
  USDC_MINT,
  assetIdToBytes,
  assetVaultPda,
  computeForestSnapshotHash,
  createPaymentReceipt,
  createSelectiveDisclosureBundle,
  decodeTxViewKey,
  deriveAssetId,
  digestToBytes,
  encodeTxViewKey,
  generateMode3ThresholdProof,
  hashNullifier,
  leafPagePda,
  pubkeyBytes,
  readAssetVaults,
  sealSelfBackupRandom,
  sha256Slices,
  utf8,
  verifyAudrenDisclosure,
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
  invRef: "INV-Q4-01",
});

// A synthetic USDC AssetVault stands in for the chain. `vaultRpc` can be any Solana RPC client in a real app.
// The check needs it because an asset id is too short to identify a token: the vault stores the full mint.
const usdcVault = new Uint8Array(ASSET_VAULT_SIZE);
usdcVault.set(utf8(MAGIC.VAULT), 0);
usdcVault.set(assetIdToBytes(usdcAsset), 12);
usdcVault.set([ASSET_KIND.SPL_TOKEN, 6], 20);
usdcVault.set(pubkeyBytes(USDC_MINT), 32);
const usdcVaultAddr = assetVaultPda(DEFAULT_PROGRAM_ID, 0, usdcAsset).address;
const vaultRpc = {
  async getAccountInfo(addr) {
    return addr === usdcVaultAddr ? { data: usdcVault, owner: DEFAULT_PROGRAM_ID, lamports: 1n } : null;
  },
};
const assetVaults = await readAssetVaults(vaultRpc, { mints: [USDC_MINT] });

const onChainLeafCm = digestToBytes(sb.cm);
assert.equal(verifyPaymentReceipt(receipt, { onChainLeafCm, assetVaults }).ok, true);
assert.equal(verifyPaymentReceipt(receipt, { onChainLeafCm: new Uint8Array(32), assetVaults }).ok, false);
// A vault that holds another mint under the same asset id: this is not USDC, so the receipt is refused.
const lookAlike = assetVaults.map((vault) => ({ ...vault, mintKey: DEFAULT_PROGRAM_ID }));
assert.equal(verifyPaymentReceipt(receipt, { onChainLeafCm, assetVaults: lookAlike }).ok, false);

// Scoped Single-TX View Key (`audtx1…`) + One-Front-Door `verifyAudrenDisclosure` (direct LeafPage RPC reads, ZERO Gateway!)
const txViewKey = encodeTxViewKey(receipt);
assert.ok(txViewKey.startsWith("audtx1"));
assert.equal(decodeTxViewKey(txViewKey)?.commitmentHex, receipt.commitmentHex);

const sb2 = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 50_000_000_000n, usdcAsset);
const gpos2 = forest.append(sb2.cm);
const receipt2 = createPaymentReceipt({
  epoch: 0,
  globalPos: gpos2,
  ownerPk: alice.ownerPk,
  rho: sb2.rho,
  amount: 50_000_000_000n,
  mint: USDC_MINT,
  invRef: "INV-Q4-02",
});
const auditLedger = { epoch: 0, leaves: [sb.cm, sb2.cm], memos: [], mails: [] };
const bundle = createSelectiveDisclosureBundle({ label: "Vendor Invoices Q4", receipts: [receipt, receipt2] });
const bundleCheck = verifySelectiveDisclosureBundle(bundle, { ledger: auditLedger, assetVaults });
assert.equal(bundleCheck.ok, true);
assert.equal(bundleCheck.verifiedCount, 2);
assert.equal(bundleCheck.totalsByMint[USDC_MINT], 200_000_000_000n);
assert.equal(
  verifySelectiveDisclosureBundle(
    createSelectiveDisclosureBundle({ label: "Dup", receipts: [receipt, receipt] }),
    { ledger: auditLedger, assetVaults },
  ).ok,
  false,
);

// Verify BOTH `audtx1…` (incl. #verify= URL) and Multi-TX Audit Bundle via `verifyAudrenDisclosure` against LeafPage PDA
const leafPage0 = new Uint8Array(LEAF_PAGE_SIZE);
leafPage0.set(utf8(MAGIC.LEAF), 0);
new DataView(leafPage0.buffer).setUint16(16, 2, true);
leafPage0.set(digestToBytes(sb.cm), LEAF_PAGE_HDR);
leafPage0.set(digestToBytes(sb2.cm), LEAF_PAGE_HDR + 32);
const leafPage0Addr = leafPagePda(DEFAULT_PROGRAM_ID, 0, 0).address;
const mockRpc = {
  async getAccountInfo(addr) {
    if (addr === leafPage0Addr) return { data: leafPage0, owner: DEFAULT_PROGRAM_ID, lamports: 1n };
    return vaultRpc.getAccountInfo(addr);
  },
  async getMultipleAccountsRich(addrs) {
    return Promise.all(addrs.map((addr) => mockRpc.getAccountInfo(addr)));
  },
};
const verifiedSingle = await verifyAudrenDisclosure(
  `https://audren.xyz/demo/?mode=permissions#verify=${txViewKey}`,
  mockRpc,
  { expectedRecipientAddress: alice.fullAddress() },
);
assert.equal(verifiedSingle.kind, "single_tx");
assert.equal(verifiedSingle.ok, true);
assert.equal(verifiedSingle.recipientMatches, true);
assert.equal(verifiedSingle.invRefUtf8, "INV-Q4-01");
const verifiedBundle = await verifyAudrenDisclosure(JSON.stringify(bundle), mockRpc);
assert.equal(verifiedBundle.kind, "bundle");
assert.equal(verifiedBundle.ok, true);
assert.equal(verifiedBundle.verifiedCount, 2);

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
// The verifier checks the proof against ITS OWN terms. A proof names its own threshold, asset, verifier and
// challenge, so a verifier that only checks a proof against itself would accept one made for someone else.
const verifierTerms = {
  programId: DEFAULT_PROGRAM_ID,
  mint: USDC_MINT,
  minThreshold: 100_000_000_000n,
  verifierId: sha256Slices(new TextEncoder().encode("exchange.example")),
  challenge: sha256Slices(new TextEncoder().encode("holdings-challenge-1")),
};
const verifyAgainst = (snap, currentSlot, expected) =>
  verifyMode3ThresholdProof({ prover, proof, forestRoots: roots, forestBasePos: bp, snapshot: snap, assetVaults, currentSlot, expected });
assert.equal(verifyAgainst(snapshot, 100n, verifierTerms).ok, true);
// Proof made for another verifier, answering another challenge, or below the required amount: rejected.
assert.equal(verifyAgainst(snapshot, 100n, { ...verifierTerms, verifierId: sha256Slices(new TextEncoder().encode("other.example")) }).ok, false);
assert.equal(verifyAgainst(snapshot, 100n, { ...verifierTerms, challenge: sha256Slices(new TextEncoder().encode("another-challenge")) }).ok, false);
assert.equal(verifyAgainst(snapshot, 100n, { ...verifierTerms, minThreshold: 100_000_000_001n }).ok, false);
// Past its expiry slot (read from the Solana clock by the verifier): rejected.
assert.equal(verifyAgainst(snapshot, 10_001n, verifierTerms).ok, false);

// After spending the note, verifying against updated IMT MUST FAIL!
imt.insert(nf1);
const postSpendSnap = {
  ...snapshot,
  slot: 101n,
  imtShards: [{ shardId: shard1, nextIdx: imt.shards[shard1].nextIdx(), root: imt.shards[shard1].root() }],
};
assert.equal(verifyAgainst(postSpendSnap, 101n, verifierTerms).ok, false);
console.log(`[holdings-proof] OK — Scoped audtx1… key + Audit Bundle + Mode 3 unspent proof (${proof.proofBytes.length} B, 0 TXs; post-spend rejected)`);
