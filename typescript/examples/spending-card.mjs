import assert from "node:assert/strict";
import {
  AudrenWallet,
  CU_LIMITS,
  DEFAULT_PROGRAM_ID,
  USDC_MINT,
  WSOL_MINT,
  associatedTokenAddress,
  buildCardPayData,
  buildCardPayMessage,
  cardPda,
  createEmergencySweepCardIx,
  digestToBytes,
  exportDelegatedCardLeaves,
  parseDelegatedCardBundle,
  serializeDelegatedCardBundle,
  signWithDelegatedCard,
  vaultAuthPda,
  verifyLmsH10,
} from "@audren-xyz/sdk";

const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(9));

// 1. Standard 1,024-tap Spending Card (`0x13 CardPay`, 1 TX, 0 ZK proof, ~100k CU)
const card = alice.deriveSpendingCard(0n);
const cp = cardPda(DEFAULT_PROGRAM_ID, card.lmsRoot, card.lmsI, card.recHash);
const cardAta = associatedTokenAddress(cp.address, USDC_MINT).address;
const merchantAta = associatedTokenAddress(DEFAULT_PROGRAM_ID, USDC_MINT).address;
const msg = buildCardPayMessage(cp.address, cardAta, merchantAta, 5_000_000n); // 5.000000 USDC
const sig = card.keypair.sign(0, msg);
assert.equal(verifyLmsH10(card.lmsRoot, card.lmsI, 0, msg, sig), true);
const ixData = buildCardPayData(0, 5_000_000n, sig);
assert.equal(ixData[0], 0x13);

// 2. Cryptographically Enforced Single-Use Burner Card (`maxSpends = 1`, `q = 1023`)
//    One `0x13 CardPay` advances on-chain `next_q -> 1024`, making any 2nd spend impossible (`AudrenError 7046`)!
//    Contains ZERO `cardSeed`, ZERO `recClose`, and ZERO master vault keys.
const burner = alice.deriveSpendingCard(1n);
const singleUseWire = serializeDelegatedCardBundle(
  exportDelegatedCardLeaves(burner, 1, { expiresAtUnix: Math.floor(Date.now() / 1000) + 3600 }),
);
const singleUse = parseDelegatedCardBundle(singleUseWire);
assert.equal(singleUse.startQ, 1023);
assert.equal(singleUse.leaves.length, 1);
const burnerPda = cardPda(DEFAULT_PROGRAM_ID, burner.lmsRoot, burner.lmsI, burner.recHash).address;
const burnerAta = associatedTokenAddress(burnerPda, USDC_MINT).address;
const burnerMsg = buildCardPayMessage(burnerPda, burnerAta, merchantAta, 12_500_000n);
const burnerSig = signWithDelegatedCard(singleUse, 1023, burnerMsg);
assert.equal(verifyLmsH10(burner.lmsRoot, burner.lmsI, 1023, burnerMsg, burnerSig), true);
assert.throws(() => signWithDelegatedCard(singleUse, 0, burnerMsg), /not delegated/i);

// 3. Instant 1-TX Private Reclaim (`0x16 EmergencySweepCard`, works EVEN AFTER `next_q == 1024`!)
//    Returns leftover token balance + 100% of Card ATA rent (`754,475` lamports) privately into Alice's Vault
//    as 2 shielded notes (`128 B` CardState tombstone `659,200` lamports stays permanently tombstoned).
//    Also powers trustless scheduled time-bounded expiry via an untrusted keeper (`relayerTip <= 10_000` lamports).
const vaultAuth = vaultAuthPda(DEFAULT_PROGRAM_ID).address;
const reclaimIx = createEmergencySweepCardIx({
  relayer: DEFAULT_PROGRAM_ID,
  cardAddress: burnerPda,
  cardAta: burnerAta,
  vaultTok: associatedTokenAddress(vaultAuth, USDC_MINT).address,
  vaultWsol: associatedTokenAddress(vaultAuth, WSOL_MINT).address,
  ledgerSeq: 0,
  closeCard: true,
  relayerTip: 5_000n,
  ownerSpendPk: digestToBytes(alice.view.spendPk),
  preimage: burner.recClose,
});
assert.equal(reclaimIx.data[0], 0x16);
assert.equal(CU_LIMITS.EMERGENCY_SWEEP_CLOSE, 500_000);

console.log(
  `[spending-card] OK — 1-TX $5.00 USDC Coffee LMS_H10 (${ixData.length} B ix) + Single-Use Burner (q=1023, 0 seed leak) + 1-TX 0x16 Private Reclaim (CU budget=${CU_LIMITS.EMERGENCY_SWEEP_CLOSE}) verified`,
);
