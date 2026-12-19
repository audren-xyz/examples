import assert from "node:assert/strict";
import {
  AudrenWallet,
  DEFAULT_PROGRAM_ID,
  TKT_FLAGS,
  USDC_MINT,
  WSOL_MINT,
  assetVaultPda,
  associatedTokenAddress,
  base58Encode,
  computeTicketOpenCtx,
  defiTicketPda,
  deriveAssetId,
  deriveDefiEphemeralRandom,
  encodeDefiRecBundle,
  escrowAuthPda,
  hashRouterSpec,
  normalizeRouterAccountsForHash,
  sha256Slices,
} from "@audren-xyz/sdk";

const wallet = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x33));
const nf1 = sha256Slices(new TextEncoder().encode("audren-custom-escrow-nf1"));
const escrow = escrowAuthPda(DEFAULT_PROGRAM_ID, 0, nf1);
const ticket = defiTicketPda(DEFAULT_PROGRAM_ID, 0, nf1);
const srcAssetId = deriveAssetId(USDC_MINT);
const dstAssetId = deriveAssetId(WSOL_MINT);
const recBundle = encodeDefiRecBundle(deriveDefiEphemeralRandom(wallet.spendSk, wallet.defiViewKey));
assert.equal(recBundle.length, 146);

// Protocol-neutral target: any compatible Solana program (DEX, vault, lending market, or custom CPI contract).
const customTargetProgram = base58Encode(
  sha256Slices(new TextEncoder().encode("audren-example-custom-solana-program")),
);

const routerAccs = normalizeRouterAccountsForHash([
  { pubkey: escrow.address, isSigner: false, isWritable: false },
  { pubkey: USDC_MINT, isSigner: false, isWritable: false },
  { pubkey: WSOL_MINT, isSigner: false, isWritable: false },
]);
const { routerIxHash, routerAccsHash } = hashRouterSpec(new Uint8Array([1, 2, 3, 4]), routerAccs);
const domainCtx = computeTicketOpenCtx({
  epoch: 0,
  suiteId: 1,
  flags: TKT_FLAGS.REFUND_LEFTOVER,
  nRouter: routerAccs.length,
  targetSeq: 12,
  swapInAmount: 10_000_000n,
  relayerFee: 0n,
  minOut: 50_000_000n,
  expirySlot: 500n,
  srcVault: assetVaultPda(DEFAULT_PROGRAM_ID, 0, srcAssetId).address,
  dstVault: assetVaultPda(DEFAULT_PROGRAM_ID, 0, dstAssetId).address,
  escrowSrcAta: associatedTokenAddress(escrow.address, USDC_MINT).address,
  escrowDstAta: associatedTokenAddress(escrow.address, WSOL_MINT).address,
  recBundle,
  routerProg: customTargetProgram,
  routerIxHash,
  routerAccsHash,
});
assert.equal(domainCtx.length, 32);
console.log(
  `[custom-escrow-cpi] OK — targetProgram=${customTargetProgram} ephemeralEscrow=${escrow.address} ticket=${ticket.address} recBundle=${recBundle.length} B defiCtx=${domainCtx.length} B`,
);
