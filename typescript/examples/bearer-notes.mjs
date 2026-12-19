import assert from "node:assert/strict";
import {
  USDC_MINT,
  createBearerClaimLink,
  decodeBearerLink,
  deriveBearerNoteKeys,
  extractBearerLinkFromUrl,
} from "@audren-xyz/sdk";

const bearerSeed = new Uint8Array(32).fill(0x5a);
const created = createBearerClaimLink(USDC_MINT, bearerSeed);
assert.ok(created.link.startsWith("audb1"));

const extracted = extractBearerLinkFromUrl(`https://audren.xyz/demo/#claim=${created.link}`);
assert.ok(extracted && extracted.viaFragment && extracted.link === created.link);

const decoded = decodeBearerLink(created.link);
assert.ok(decoded);
const keys = deriveBearerNoteKeys(decoded.bearerSeed);
assert.deepEqual(keys.wallet.ownerPk, created.wallet.ownerPk);
assert.equal(keys.wallet.fullAddress(), created.wallet.fullAddress());
assert.ok(keys.wallet.fullAddress().startsWith("audpq1"));
console.log(`[bearer-notes] OK — Portable zero-KEM Claim Link ${created.link.slice(0, 26)}... verified via URL fragment`);
