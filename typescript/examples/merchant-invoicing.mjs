import assert from "node:assert/strict";
import {
  AudrenWallet,
  USDC_MINT,
  createPaymentReceipt,
  deriveAssetId,
  digestToBytes,
  hashNoteU64,
  sendStealthXwingRandom,
  verifyPaymentReceipt,
} from "@audren-xyz/sdk";

const merchant = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x71));
const usdcAsset = deriveAssetId(USDC_MINT);
const invoiceAmount = 49_990_000n; // $49.99 USDC

// Customer seals a private payment to the merchant's public X-Wing address
const sealed = sendStealthXwingRandom(merchant.ownerPk, merchant.xwingPk, invoiceAmount, usdcAsset);
const expectedCm = hashNoteU64(merchant.ownerPk, sealed.rho, invoiceAmount, usdcAsset);
assert.deepEqual(sealed.cm, expectedCm);

// Customer shares a Mode 1 Payment Receipt binding exact commitment & amount to the invoice
const receipt = createPaymentReceipt({
  epoch: 0,
  globalPos: 7,
  ownerPk: merchant.ownerPk,
  rho: sealed.rho,
  amount: invoiceAmount,
  mint: USDC_MINT,
});
assert.equal(verifyPaymentReceipt(receipt, digestToBytes(expectedCm)).ok, true);
console.log(
  `[merchant-invoicing] OK — $49.99 private USDC payment (${sealed.mail1155.length} B X-Wing mail) + verifiable Mode 1 receipt`,
);
