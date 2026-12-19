import assert from "node:assert/strict";
import {
  AudrenWallet,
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

const bearerWallet = AudrenWallet.fromSeed(decoded.bearerSeed);
assert.ok(bearerWallet.fullAddress().startsWith("audpq1"));
console.log(`[bearer-notes] OK — Portable zero-KEM Claim Link ${created.link.slice(0, 26)}... verified via URL fragment`);
