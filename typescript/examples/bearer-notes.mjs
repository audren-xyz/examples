import assert from "node:assert/strict";
import {
  CommitmentTree,
  GmaLedgerState,
  IndexedNullifierTree,
  USDC_MINT,
  buildBearerClaimLinkDepositMemo,
  buildBearerClaimLinkFundingMemo,
  bytesToHex,
  computeNoteCmKb,
  createBearerClaimLink,
  deriveAssetIdKb,
  digestToBytes,
  extractBearerLinkFromUrl,
  inspectBearerClaimLink,
  zeroDigestAt,
} from "@audren-xyz/sdk";

/**
 * Zero-KEM Portable Bearer Claim Links (`audb1…`, BIP-350 Bech32m).
 *
 * - Funding from Vault via `0x09 Transact` uses `n_kem = 0` (`0 B` KemPage rent -> ~$0.0289 vs ~$0.2065 first contact!).
 * - Share ONLY in a URL `#fragment` (`https://your.app/claim#claim=audb1…`) so servers/referrers never log it.
 * - Recipient needs zero prior Audren account or contact channel, inspects purely via `gMA`, and claims either
 *   privately into their Vault (`0x09` 1-out, `n_kem = 0`) or directly to any Solana address (`0x0B Exit`, even 0 SOL).
 */

const usdcAsset = deriveAssetIdKb(USDC_MINT);
const created = createBearerClaimLink(USDC_MINT, new Uint8Array(32).fill(0x42));
assert.ok(created.link.startsWith("audb1"));

// Fragment-safe URL hygiene (rejects query-string `?claim=` placement!)
const shareUrl = `https://audren.xyz/demo${created.urlFragment}`;
const parsed = extractBearerLinkFromUrl(shareUrl);
assert.equal(parsed?.link, created.link);
assert.equal(parsed?.viaFragment, true);
assert.equal(extractBearerLinkFromUrl(`https://audren.xyz/demo?claim=${created.link}`), null);

// 1. Fund with 10 USDC from Vault (`0x09 Transact`, n_out=2, n_kem=0 -> ZERO KemPage rent!)
//    AND 5 USDC via 1-TX `0x02 Deposit` (also ZERO KemPage rent!)
const depMemo = buildBearerClaimLinkDepositMemo(
  created.wallet,
  new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]),
  usdcAsset,
  5_000_000n,
);
const fakeNf0 = new Uint32Array([11, 22, 33, 44, 55, 66, 77, 88]);
const txMemo = buildBearerClaimLinkFundingMemo(created.wallet, fakeNf0, 1, usdcAsset, 10_000_000n);

const cmTree = new CommitmentTree();
const imt = new IndexedNullifierTree();
const spentNfs = new Set();
const z0 = zeroDigestAt(0);
const txCm1 = computeNoteCmKb(txMemo.stealth, usdcAsset, 10_000_000n, txMemo.effBlind4);
const bidx0 = cmTree.appendBundle(depMemo.commitment, z0, z0);
const bidx1 = cmTree.appendBundle(z0, txCm1, z0);
const nf0Bytes = digestToBytes(fakeNf0);
const nf1Bytes = new Uint8Array(32).fill(0xee);
imt.insert(nf0Bytes);
imt.insert(nf1Bytes);
spentNfs.add(bytesToHex(nf0Bytes));
spentNfs.add(bytesToHex(nf1Bytes));

const ledger = new GmaLedgerState(
  [
    { kind: "deposit", bidx: bidx0, cm0: digestToBytes(depMemo.commitment), memo21: depMemo.memo },
    {
      kind: "transact",
      bidx: bidx1,
      nOut: 2,
      nKem: 0,
      nf0: nf0Bytes,
      nf1: nf1Bytes,
      cms: [digestToBytes(z0), digestToBytes(txCm1)],
      memos: [new Uint8Array(13), txMemo.memo],
    },
  ],
  [], // ZERO KemPage entries required!
  cmTree,
  imt,
  spentNfs,
);

// 2. Recipient inspects `#claim=audb1...` purely via gMA -> sees 15.00 USDC claimable
const before = inspectBearerClaimLink(shareUrl, ledger, [usdcAsset]);
assert.equal(before.status, "claimable");
assert.equal(before.unspentNotes.length, 2);
assert.equal(before.totalByAssetHex[bytesToHex(digestToBytes(usdcAsset))], 15_000_000n);

// 3. Once swept (nullifiers enter IMT), link status flips to "claimed_or_empty"
for (const note of before.unspentNotes) {
  imt.insert(note.nullifier);
  spentNfs.add(bytesToHex(note.nullifier));
}
const after = inspectBearerClaimLink(created.link, ledger, [usdcAsset]);
assert.equal(after.status, "claimed_or_empty");

console.log(
  `[bearer-notes] OK — zero-KEM claim link (${created.link.slice(0, 26)}...) funded 15.00 USDC (0 B KemPage), inspected via #fragment, and verified claimed_or_empty after sweep`,
);
