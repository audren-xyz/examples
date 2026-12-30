import assert from "node:assert/strict";
import {
  AudrenWallet,
  USDC_MINT,
  createPaymentReceipt,
  decodeInvRefUtf8,
  deriveAssetId,
  digestToBytes,
  hashNoteU64,
  normalizeInvRef,
  sendFirstContact,
  verifyPaymentReceipt,
} from "@audren-xyz/sdk";
import { mockAssetVaults } from "../../../audren/packages/sdk/test/mock-ledger.mjs";

const merchant = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x71));
const customer = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x72));
const usdc = { mint: USDC_MINT, decimals: 6, attempt: 0 };
const usdcAsset = deriveAssetId(usdc.mint, usdc.decimals);
const invoiceAmount = 49_990_000n; // $49.99 USDC
const invRef = normalizeInvRef("INV-2026-42");

// Customer seals a private payment with an encrypted 88-bit invoice reference (0 extra rent!)
// With a real recipient, the keys come from `lookupReceivingKeys(address, rpc, { cluster })`, which checks them.
const sealed = sendFirstContact({
  senderSeed: customer.masterSeed,
  recipient: { ownerPk: merchant.ownerPk, xwingPk: merchant.xwingPk },
  amount: invoiceAmount,
  assetId: usdcAsset,
  cluster: "mainnet-beta",
  invRef,
});
const expectedCm = hashNoteU64(merchant.ownerPk, sealed.rho, invoiceAmount, usdcAsset);
assert.deepEqual(sealed.cm, expectedCm);

// Merchant's watch-only IncomingViewingKey (`audivk1...`, ZERO spend_sk, ZERO nk!) decrypts the payment & invoice reference
const scanner = merchant.exportIvk().buildXwingScanner();
const opened = scanner.scanMail(sealed.mail1166, expectedCm);
assert.ok(opened);
assert.equal(opened.note.amount, invoiceAmount);
assert.equal(decodeInvRefUtf8(opened.note.invRef), "INV-2026-42");

// Customer shares a Mode 1 Payment Receipt carrying the exact commitment, amount, and unverified invoice metadata
const receipt = createPaymentReceipt({
  epoch: 0,
  globalPos: 7,
  ownerPk: merchant.ownerPk,
  rho: sealed.rho,
  amount: invoiceAmount,
  asset: usdc,
  invRef,
});
assert.ok(receipt.invRefHex, "receipt carries invRefHex metadata");
// The token's on-chain vault, because an asset id is too short to identify a mint. With an RPC:
// `await readAssetVaults(rpc, { assets: [usdc] })`, or let `verifyAudrenDisclosure` read everything.
const assetVaults = mockAssetVaults(USDC_MINT);
assert.equal(verifyPaymentReceipt(receipt, { onChainLeafCm: digestToBytes(expectedCm), assetVaults }).ok, true);
assert.equal(verifyPaymentReceipt(receipt, { onChainLeafCm: new Uint8Array(32), assetVaults }).ok, false);
assert.equal(verifyPaymentReceipt(receipt, { onChainLeafCm: digestToBytes(expectedCm) }).ok, false);
console.log(
  `[merchant-invoicing] OK — $49.99 private USDC payment (${sealed.mail1166.length} B X-Wing mail, invRef="${decodeInvRefUtf8(opened.note.invRef)}" via audivk1) + verifiable Mode 1 receipt`,
);
