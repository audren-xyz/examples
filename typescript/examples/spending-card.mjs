import assert from "node:assert/strict";
import { AudrenWallet, DEFAULT_PROGRAM_ID, USDC_MINT, associatedTokenAddress, buildCardPayData, buildCardPayMessage, cardPda, verifyLmsH10 } from "@audren-xyz/sdk";

const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(9));
const card = alice.deriveSpendingCard(0n);
const cp = cardPda(DEFAULT_PROGRAM_ID, card.lmsRoot, card.lmsI, card.recHash);
const cardAta = associatedTokenAddress(cp.address, USDC_MINT).address;
const merchantAta = associatedTokenAddress(DEFAULT_PROGRAM_ID, USDC_MINT).address;
const msg = buildCardPayMessage(cp.address, cardAta, merchantAta, 5_000_000n); // 5.000000 USDC (6 decimals)
const sig = card.keypair.sign(0, msg);
assert.equal(verifyLmsH10(card.lmsRoot, card.lmsI, 0, msg, sig), true);
const ixData = buildCardPayData(0, 5_000_000n, sig);
assert.equal(ixData[0], 0x13);
console.log(`[spending-card] OK — 1-TX $5.00 USDC Coffee LMS_H10 verified (${ixData.length} B ix, card=${cp.address}, ata=${cardAta})`);
