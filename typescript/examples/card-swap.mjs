/**
 * Two ways to turn the output of a trade into a private note in the same transaction:
 * 1. `0x03 DepositMasp` with `defiDst`, for a program or wallet that learns the amount only when it deposits.
 * 2. `0x12 CardSwap` with `RE_SHIELD`: a token Card swaps, and the proceeds go straight into the pool.
 * The seed finds both notes again.
 */
import assert from "node:assert/strict";
import {
  ASSET_KIND,
  AudrenWallet,
  CARD_FLAGS,
  DEFAULT_PROGRAM_ID,
  JUPITER_V6_PROGRAM_ID,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  USDC_MINT,
  WSOL_MINT,
  associatedTokenAddress,
  cardAtaPda,
  computeCardSwapReshieldDst,
  deriveAssetId,
  deriveDefiEphemeralRandom,
  digestToBytes,
  hashNoteU64,
  hashRouterSpec,
  ixCardSwap,
  ixDepositMasp,
  openDefiDynMemo,
  vaultAtaPda,
  verifyCardSwapSig,
} from "@audren-xyz/sdk";

const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x42));
const payer = "3uWi9x2SRpmjztkpkr2WWeBoVq3exjXG2YfDWLvm8KsQ";
const wsol = { mint: WSOL_MINT, decimals: 9 };
const wsolAssetId = deriveAssetId(wsol.mint, wsol.decimals);

// ---------------------------------------------------------------------------
// 1. Deposit whose amount is known only on chain
// ---------------------------------------------------------------------------
const incoming = deriveDefiEphemeralRandom(alice.spendSk, alice.defiViewKey);
const depositIx = ixDepositMasp({
  depositor: payer,
  epoch: 0,
  asset: wsol,
  tokenProg: SPL_TOKEN_PROGRAM_ID,
  userAta: associatedTokenAddress(payer, WSOL_MINT).address,
  grossAmount: 25_000_000n,
  ownerPk: incoming.ephemPk,
  rho: incoming.dstRho,
  leafPageId: 0,
  defiDst: { defiNonce: incoming.defiNonce, viewTag: incoming.viewTagDst, mask16: incoming.maskDst, memoPageId: 0 },
});
assert.equal(depositIx.data.length, 105);

// What the program writes next to the note: the nonce, then amount and asset id under the mask. The seed opens it.
const memo55 = new Uint8Array(55);
memo55.set(incoming.defiNonce, 0);
const plain = new DataView(new ArrayBuffer(16));
plain.setBigUint64(0, 25_000_000n, true);
plain.setUint32(8, wsolAssetId[0], true);
plain.setUint32(12, wsolAssetId[1], true);
for (let i = 0; i < 16; i++) memo55[12 + i] = plain.getUint8(i) ^ incoming.maskDst[i];
const cm = hashNoteU64(incoming.ephemPk, incoming.dstRho, 25_000_000n, wsolAssetId);
const found = openDefiDynMemo(alice.spendSk, alice.defiViewKey, false, incoming.viewTagDst, memo55, cm);
assert.equal(found?.amount, 25_000_000n);

// ---------------------------------------------------------------------------
// 2. Card swap into the pool
// ---------------------------------------------------------------------------
const card = alice.deriveSpendingCard({
  cluster: "mainnet-beta",
  assetKind: ASSET_KIND.SPL_TOKEN,
  mintKey: USDC_MINT,
  reclaimDest: associatedTokenAddress(payer, USDC_MINT).address,
  inactivitySlots: 432_000n,
});
const output = deriveDefiEphemeralRandom(alice.spendSk, alice.defiViewKey);
const dstAta = vaultAtaPda(DEFAULT_PROGRAM_ID, 0, wsolAssetId).address;
// In a real swap the route comes from `AudrenSwapRouter`.
const routerIxData = new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd]);
const routerAccs = [{ pubkey: payer, isSigner: false, isWritable: false }];

const swap = {
  routerProg: JUPITER_V6_PROGRAM_ID,
  maxIn: 10_000_000n,
  minOut: 50_000_000n,
  flags: CARD_FLAGS.RE_SHIELD,
  expirySlot: 1_000n,
};
const signed = {
  ...swap,
  ...hashRouterSpec(routerIxData, routerAccs),
  boundPayer: SYSTEM_PROGRAM_ID,
  // The signature covers the note, so a relayer cannot send the proceeds anywhere else.
  dstAta: computeCardSwapReshieldDst({
    dstAta,
    epoch: 0,
    ownerPk: digestToBytes(output.ephemPk),
    rho: digestToBytes(output.dstRho),
    defiNonce: output.defiNonce,
    viewTag: output.viewTagDst,
    mask16: output.maskDst,
  }),
};
// `persistNextTap` must store the number durably before it returns: a tap key must never sign twice.
const { leafIdx, proof } = await card.signSwapPersisted({ ...signed, persistNextTap: () => {} });
const check = { ...signed, cardId: card.cardId, configHash: card.configHash, expectedRoot: card.root, leafIdx, proof };
assert.equal(verifyCardSwapSig(check), true);
assert.equal(verifyCardSwapSig({ ...check, minOut: 1n }), false);

const swapIx = ixCardSwap({
  ...swap,
  payer,
  cardPda: card.address,
  cardAta: cardAtaPda(DEFAULT_PROGRAM_ID, card.address).address,
  dstAta,
  srcMint: USDC_MINT,
  srcTokProg: SPL_TOKEN_PROGRAM_ID,
  dstMint: WSOL_MINT,
  dstTokProg: SPL_TOKEN_PROGRAM_ID,
  routerAccs,
  routerIxData,
  leafIdx,
  proof,
  reShield: {
    epoch: 0,
    assetId: wsolAssetId,
    ownerPk: output.ephemPk,
    rho: output.dstRho,
    defiNonce: output.defiNonce,
    viewTag: output.viewTagDst,
    mask16: output.maskDst,
    leafPageId: 0,
    memoPageId: 0,
  },
});
assert.equal(swapIx.data.length, 926 + routerIxData.length + 100);

console.log(`[card-swap] OK: deposit of ${depositIx.data.length} B found again from the seed, Card swap into the pool of ${swapIx.data.length} B`);
