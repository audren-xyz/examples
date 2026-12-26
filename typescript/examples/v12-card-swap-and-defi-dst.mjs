import assert from "node:assert/strict";
import {
  ASSET_KIND,
  AudrenWallet,
  CARD_FLAGS,
  DEFAULT_PROGRAM_ID,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  associatedTokenAddress,
  cardAtaPda,
  cardPda,
  computeCardConfigHash,
  computeCardSwapReshieldDst,
  deriveAssetId,
  deriveDefiEphemeral,
  digestToBytes,
  hashNoteU64,
  hashRouterSpec,
  ixCardSwap,
  ixDepositMasp,
  openDefiDynMemo,
  vaultAtaPda,
  verifyCardSwapSig,
} from "@audren-xyz/sdk";

// Audren v1.2.0 offline runnable example:
// 1. 0x03 DepositMasp with DEP_FLAG_HAS_DEFI_DST (0x04) — deterministic 1-TX variable-output DeFi-to-MASP deposit + cold-seed memo recovery
// 2. 0x12 CardSwap with CARD_FLAGS.RE_SHIELD (0x04) — 1-TX SPL/Token-2022 Spending Card DEX swap settling directly into MaspPool

const USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const WSOL_MINT = "So11111111111111111111111111111111111111112";
const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x42));
const payer = "3uWi9x2SRpmjztkpkr2WWeBoVq3exjXG2YfDWLvm8KsQ";
const routerProg = "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4";
const routerIxData = new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd]);
const routerAccs = [{ pubkey: payer, isSigner: false, isWritable: false }];

// ---------------------------------------------------------------------------
// 1. 0x03 DepositMasp + DEP_FLAG_HAS_DEFI_DST = 0x04 (zero X-Wing, cold-seed recoverable)
// ---------------------------------------------------------------------------
const defiNonce = new Uint8Array(12).fill(0x11);
const ephem = deriveDefiEphemeral(alice.spendSk, alice.defiViewKey, defiNonce);
const wsolAssetId = deriveAssetId(WSOL_MINT);
const userWsolAta = associatedTokenAddress(payer, WSOL_MINT, SPL_TOKEN_PROGRAM_ID).address;

const depIx = ixDepositMasp({
  depositor: payer,
  epoch: 0,
  assetKind: ASSET_KIND.SPL_TOKEN,
  mint: WSOL_MINT,
  tokenProg: SPL_TOKEN_PROGRAM_ID,
  userAta: userWsolAta,
  grossAmount: 25_000_000n,
  ownerPk: ephem.ephemPk,
  rho: ephem.dstRho,
  leafPageId: 0,
  defiDst: {
    defiNonce: ephem.defiNonce,
    viewTag: ephem.viewTagDst,
    mask16: ephem.maskDst,
    memoPageId: 0,
  },
});
assert.equal(depIx.data[0], 0x03, "opcode 0x03 DepositMasp");
assert.equal(depIx.data[1], 0x04, "DEP_FLAG_HAS_DEFI_DST = 0x04");
assert.equal(depIx.data.length, 105, "exact 105 B wire payload for 0x03 DEFI_DST");
assert.equal(depIx.keys.length, 13, "13 accounts for SPL/T22 0x03 with CompactMemoPage");
assert.equal(depIx.keys[3].isWritable, true, "poolConfig must be writable when attaching CompactMemoPage");

// Simulate the 55 B MEMO_FLAG_DEFI_DST (flags = 2) record written on-chain and recover from cold seed
const memo55 = new Uint8Array(55);
memo55.set(ephem.defiNonce, 0);
const plain16 = new Uint8Array(16);
const dv = new DataView(plain16.buffer);
dv.setBigUint64(0, 25_000_000n, true);
dv.setUint32(8, wsolAssetId[0], true);
dv.setUint32(12, wsolAssetId[1], true);
for (let i = 0; i < 16; i++) memo55[12 + i] = plain16[i] ^ ephem.maskDst[i];

const expectedCm = hashNoteU64(ephem.ephemPk, ephem.dstRho, 25_000_000n, wsolAssetId);
const recovered = openDefiDynMemo(alice.spendSk, alice.defiViewKey, false, ephem.viewTagDst, memo55, expectedCm);
assert.ok(recovered, "cold seed must recover MEMO_FLAG_DEFI_DST note");
assert.equal(recovered.amount, 25_000_000n);
assert.deepEqual(recovered.assetId, wsolAssetId);

// ---------------------------------------------------------------------------
// 2. 0x12 CardSwap + CARD_FLAGS.RE_SHIELD = 0x04 (1-TX atomic swap -> MaspPool)
// ---------------------------------------------------------------------------
const reclaimDest = associatedTokenAddress(payer, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address;
const card = alice.deriveSpendingCard({
  cardNonce: 0,
  assetKind: ASSET_KIND.SPL_TOKEN,
  mintKey: USDC_MINT,
  reclaimDest,
  inactivitySlots: 432_000n,
});
const cfgHash = computeCardConfigHash({
  assetKind: ASSET_KIND.SPL_TOKEN,
  mintKey: USDC_MINT,
  wotsRoot: card.root,
  recoveryRoot: card.recoveryRoot,
  reclaimDest,
  inactivitySlots: 432_000n,
});
const cPda = cardPda(DEFAULT_PROGRAM_ID, card.cardId, cfgHash).address;
const cAta = cardAtaPda(DEFAULT_PROGRAM_ID, cPda).address;
const dstVaultAta = vaultAtaPda(DEFAULT_PROGRAM_ID, 0, wsolAssetId).address;

const swapNonce = new Uint8Array(12).fill(0x22);
const swapEphem = deriveDefiEphemeral(alice.spendSk, alice.defiViewKey, swapNonce);
const reShieldDstHash = computeCardSwapReshieldDst({
  dstAta: dstVaultAta,
  epoch: 0,
  ownerPk: digestToBytes(swapEphem.ephemPk),
  rho: digestToBytes(swapEphem.dstRho),
  defiNonce: swapEphem.defiNonce,
  viewTag: swapEphem.viewTagDst,
  mask16: swapEphem.maskDst,
});

const { routerIxHash, routerAccsHash } = hashRouterSpec(routerIxData, routerAccs);
let persistedNext = 0;
const { leafIdx, proof } = await card.signSwapPersisted({
  cardPda: cPda,
  leafIdx: 0,
  dstAta: reShieldDstHash,
  routerProg,
  boundPayer: SYSTEM_PROGRAM_ID,
  maxIn: 10_000_000n,
  minOut: 50_000_000n,
  flags: CARD_FLAGS.RE_SHIELD,
  expirySlot: 1_000n,
  routerIxHash,
  routerAccsHash,
  persistNextTap: (next) => {
    persistedNext = next;
  },
});
assert.equal(leafIdx, 0);
assert.equal(persistedNext, 1);
assert.equal(
  verifyCardSwapSig({
    cardId: card.cardId,
    cardPda: cPda,
    expectedRoot: card.root,
    leafIdx,
    expirySlot: 1_000n,
    dstAta: reShieldDstHash,
    routerProg,
    boundPayer: SYSTEM_PROGRAM_ID,
    maxIn: 10_000_000n,
    minOut: 50_000_000n,
    flags: CARD_FLAGS.RE_SHIELD,
    routerIxHash,
    routerAccsHash,
    proof,
  }),
  true,
  "WOTS+ CardSwap RE_SHIELD signature must verify locally",
);

const swapIx = ixCardSwap({
  payer,
  cardPda: cPda,
  cardAta: cAta,
  dstAta: dstVaultAta,
  srcMint: USDC_MINT,
  srcTokProg: SPL_TOKEN_PROGRAM_ID,
  dstMint: WSOL_MINT,
  dstTokProg: SPL_TOKEN_PROGRAM_ID,
  routerProg,
  routerAccs,
  flags: CARD_FLAGS.RE_SHIELD,
  leafIdx,
  maxIn: 10_000_000n,
  minOut: 50_000_000n,
  expirySlot: 1_000n,
  proof,
  routerIxData,
  reShield: {
    epoch: 0,
    ownerPk: swapEphem.ephemPk,
    rho: swapEphem.dstRho,
    defiNonce: swapEphem.defiNonce,
    viewTag: swapEphem.viewTagDst,
    mask16: swapEphem.maskDst,
    leafPageId: 0,
    memoPageId: 0,
  },
});
assert.equal(swapIx.data[0], 0x12, "opcode 0x12 CardSwap");
assert.equal(swapIx.data[1], CARD_FLAGS.RE_SHIELD, "CARD_FLAGS.RE_SHIELD = 0x04");
assert.equal(swapIx.data.length, 926 + routerIxData.length + 100, "926 B header + routerIxData + 100 B re-shield trailer");
assert.equal(swapIx.keys.length, 9 + routerAccs.length + 6, "9 fixed + routerAccs + 6 MASP tail accounts");

console.log("OK v12-card-swap-and-defi-dst: 0x03 DEP_FLAG_HAS_DEFI_DST (105 B) + cold-seed memo recovery + 0x12 CardSwap RE_SHIELD (1,030 B) verified");
