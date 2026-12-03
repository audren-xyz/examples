/**
 * Audren v1 Example — Private Merchant Checkout, Encrypted 14 B Payment Memos (`payment_id`)
 * & Mode 1 vs. Mode 2 Privacy Boundary.
 *
 * Demonstrates how any merchant, payroll system, or P2P wallet reconciles private payments
 * using ONE static `aud1...` address without leaking revenue or customer links on-chain:
 *   1. Merchant derives an isolated `#2 Merchant` HD sub-account (`deriveSubaccountKeys`) and
 *      hands ONLY its read-only Mode 2 `FullViewingKey` (`exportSubaccountFullViewingKey`) to
 *      the backend scanner (zero spend authority).
 *   2. Checkout creates an `audren:<aud1...>?paymentId=INV-2026-0042&...` payment URI/QR payload
 *      (`buildAudrenPaymentUri`, with `?memo=` also accepted on parse) carrying a unique 14-byte invoice reference.
 *   3. Customer wallet parses the URI (`parseAudrenPaymentUri`), encodes `payment_id`
 *      (`encodePaymentId`), and encrypts the 106-byte ChaCha20-Poly1305 AEAD note memo.
 *   4. Watch-only backend scans with ONLY Mode 2 FVK (`tryDecryptAndVerifyMemo`), stores the
 *      verified note in `CompactWalletStore`, and marks the invoice paid via
 *      `store.notesByPaymentId('INV-2026-0042')` — while confirming strangers see only 106 B
 *      of authenticated ciphertext.
 *   5. Mode 1 vs. Mode 2 privacy boundary: exporting a Mode 1 `SelectiveDisclosureProof` lets
 *      an auditor verify exact mint and amount against `SubtreePage` WITHOUT exposing the
 *      private `'INV-2026-0042'` memo text (`payment_id` is authenticated inside the AEAD memo
 *      and intentionally excluded from the Poseidon5 commitment).
 */

import assert from 'node:assert/strict';
import {
  CompactWalletStore,
  base58Decode,
  buildAudrenPaymentUri,
  computeNoteCommitment,
  decodePaymentIdUtf8,
  deriveAssetId,
  deriveKeysFromSeed,
  deriveStealthOwner,
  deriveSubaccountKeys,
  encodePaymentId,
  encryptNoteMemo,
  exportFullViewingKey,
  exportSelectiveDisclosureProof,
  exportSubaccountFullViewingKey,
  formatPaymentId,
  frFromBeBytesStrict,
  frToBeBytes,
  parseAudrenAddress,
  parseAudrenPaymentUri,
  tryDecryptAndVerifyMemo,
  verifySelectiveDisclosureProof,
} from '@audren-xyz/sdk';

const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';

function main() {
  console.log('=== Audren v1 Private Merchant Checkout & Encrypted 14 B Payment Memo Example ===');

  // OFFLINE DEMO SEEDS ONLY: production wallets MUST use crypto.getRandomValues(new Uint8Array(32)).
  const merchantSeed = new Uint8Array(32).fill(0x21);
  const strangerSeed = new Uint8Array(32).fill(0x99);
  const ephSecret = new Uint8Array(32).fill(0x42);

  // 1. Merchant isolates checkout traffic on sub-account #2 and exports ONLY a read-only FVK
  const merchantRoot = deriveKeysFromSeed(merchantSeed);
  const merchantAccount = deriveSubaccountKeys(merchantSeed, 2);
  const merchantFvk = exportSubaccountFullViewingKey(merchantSeed, 2);
  assert.notEqual(merchantRoot.address, merchantAccount.address);
  assert.equal('spendSk' in merchantFvk, false, 'Mode 2 FVK must never carry spendSk');
  console.log(`[1/5 MERCHANT]  Isolated #2 Merchant address: ${merchantAccount.address}`);
  console.log('                Exported read-only Mode 2 FVK (zero spend authority)');

  // 2. Checkout generates a unique invoice payment URI for Order INV-2026-0042 (250 USDC)
  const invoiceRef = 'INV-2026-0042';
  const invoiceAmount = 250_000_000n; // 250 USDC (6 decimals)
  const paymentUri = buildAudrenPaymentUri({
    address: merchantAccount.address,
    paymentId: invoiceRef,
    mint: USDC_MINT,
    amount: invoiceAmount,
    label: 'Order #0042',
  });
  console.log(`[2/5 INVOICE]   Payment URI: ${paymentUri}`);

  // 3. Customer wallet parses the payment URI and seals the 106 B ChaCha20-Poly1305 AEAD memo
  const parsed = parseAudrenPaymentUri(paymentUri);
  assert.equal(parsed.address, merchantAccount.address);
  assert.equal(parsed.paymentIdDisplay, invoiceRef);
  assert.equal(parsed.mint, USDC_MINT);
  assert.equal(parsed.amount, invoiceAmount);

  const recipient = parseAudrenAddress(parsed.address);
  const usdcBytes = base58Decode(parsed.mint);
  const assetId = deriveAssetId(usdcBytes);
  const paymentId14 = parsed.paymentIdBytes ?? encodePaymentId(invoiceRef);
  const { tweak, blinding, memo } = encryptNoteMemo(
    recipient.viewPk,
    ephSecret,
    parsed.amount,
    usdcBytes,
    paymentId14,
  );
  const stealthOwnerFr = deriveStealthOwner(frFromBeBytesStrict(recipient.spendPk), tweak);
  const cmBe = frToBeBytes(computeNoteCommitment(stealthOwnerFr, assetId, parsed.amount, blinding));
  console.log(
    `[3/5 CUSTOMER]  Sealed ${memo.length} B AEAD memo carrying encrypted payment_id "${invoiceRef}" (${paymentId14.length} B)`,
  );

  // 4. Watch-only backend scans with ONLY Mode 2 FVK and reconciles by payment_id
  const strangerKeys = deriveKeysFromSeed(strangerSeed);
  const strangerFvk = exportFullViewingKey(strangerKeys);
  const strangerView = tryDecryptAndVerifyMemo(strangerFvk, memo, cmBe);
  assert.equal(strangerView, null, 'Stranger must not decrypt the encrypted memo');

  const decrypted = tryDecryptAndVerifyMemo(merchantFvk, memo, cmBe);
  assert.ok(decrypted, 'Merchant Mode 2 FVK must decrypt and verify commitment');
  assert.equal(decodePaymentIdUtf8(decrypted.paymentId), invoiceRef);
  assert.equal(formatPaymentId(decrypted.paymentId), invoiceRef);

  const store = new CompactWalletStore(0, 0n);
  const recorded = store.recordVerifiedMemo({
    fvk: merchantFvk,
    laneId: 0,
    leafIdx: 0n,
    decrypted,
    cmBe,
  });
  assert.ok(recorded, 'CompactWalletStore must record verified note');

  const matched = store.notesByPaymentId(invoiceRef, { mint: USDC_MINT });
  assert.equal(matched.length, 1);
  assert.equal(matched[0].amount, invoiceAmount);
  console.log(
    `[4/5 BACKEND]   Watch-only Mode 2 FVK matched "${formatPaymentId(matched[0].paymentId)}" -> ${Number(matched[0].amount) / 1e6} USDC PAID (stranger sees opaque 106 B ciphertext)`,
  );

  // 5. Mode 1 Selective Disclosure proves amount & mint WITHOUT exposing private payment_id text
  const receipt = exportSelectiveDisclosureProof(matched[0]);
  assert.equal(verifySelectiveDisclosureProof(receipt, cmBe), true);
  assert.equal('paymentId' in receipt, false, 'Mode 1 receipt must not carry paymentId field');
  const receiptJson = JSON.stringify(receipt, (_k, v) =>
    typeof v === 'bigint' ? v.toString() : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : v,
  );
  assert.equal(
    receiptJson.includes(invoiceRef) || receiptJson.includes(Buffer.from(paymentId14).toString('hex')),
    false,
    'Mode 1 SelectiveDisclosureProof must not expose private payment_id memo text or bytes',
  );
  console.log(
    `[5/5 MODE 1]    Verified Mode 1 receipt against SubtreePage leaf (${Number(receipt.amount) / 1e6} USDC) — private memo "${invoiceRef}" NOT leaked`,
  );
}

main();
