import assert from "node:assert/strict";
import {
  CLUSTER_ID_MAINNET,
  MEMO_FLAG,
  USDC_MINT,
  base58Decode,
  createBearerClaimLink,
  createSenderBearerClaimLink,
  decodeBearerLink,
  deriveAssetId,
  deriveBearerNoteKeys,
  deriveSenderBearerSeed,
  extractBearerLinkFromUrl,
  scanSenderBearerLinks,
  sealBearerFundingMemo,
} from "@audren-xyz/sdk";

const usdc = { mint: USDC_MINT, decimals: 6 };

// 1. Standalone portable claim link
const bearerSeed = new Uint8Array(32).fill(0x5a);
const created = createBearerClaimLink(usdc, bearerSeed);
assert.ok(created.link.startsWith("audb1"));

const extracted = extractBearerLinkFromUrl(`https://audren.xyz/demo/#claim=${created.link}`);
assert.ok(extracted && extracted.viaFragment && extracted.link === created.link);

const decoded = decodeBearerLink(created.link);
assert.ok(decoded);
const keys = deriveBearerNoteKeys(decoded.bearerSeed);
assert.deepEqual(keys.wallet.ownerPk, created.wallet.ownerPk);
assert.equal(keys.wallet.fullAddress(), created.wallet.fullAddress());
assert.ok(keys.wallet.fullAddress().startsWith("audpq1"));

// 2. Deterministic cluster/epoch-scoped seed-recoverable sender Claim Link + cold BIP-44 gap scan
const masterSeed = new Uint8Array(32).fill(0x61);
const mainScope = { cluster: "mainnet-beta", epoch: 0 };
const senderLink0 = createSenderBearerClaimLink(masterSeed, 0, usdc, mainScope);
assert.deepEqual(senderLink0.bearerSeed, deriveSenderBearerSeed(masterSeed, 0, mainScope));
assert.notDeepEqual(
  senderLink0.bearerSeed,
  deriveSenderBearerSeed(masterSeed, 0, { cluster: "devnet", epoch: 0 }),
  "Devnet and Mainnet bearer seeds MUST never collide",
);
const usdcAsset = deriveAssetId(usdc.mint, usdc.decimals);
const memo0 = sealBearerFundingMemo(senderLink0.wallet, 25_000_000n, usdcAsset, new Uint8Array(12).fill(7));
const scanned = scanSenderBearerLinks(
  masterSeed,
  {
    epoch: 0,
    config: { clusterId: base58Decode(CLUSTER_ID_MAINNET) },
    leaves: [memo0.cm],
    memos: [{ globalPos: 0, flags: MEMO_FLAG.CONTACT_CH, viewTag: memo0.viewTag, payload: memo0.backup55 }],
    mails: [],
  },
  { cluster: "mainnet-beta", gapLimit: 5 },
);
assert.equal(scanned.links.length, 1);
assert.equal(scanned.links[0].status, "claimable");
assert.equal(scanned.links[0].unspentNotes[0].amount, 25_000_000n);
assert.equal(scanned.nextUnusedIndex, 1n);
console.log(
  `[bearer-notes] OK — Portable & seed-recoverable Claim Links (${created.link.slice(0, 22)}... / scanned index #0 = 25 USDC) verified`,
);
