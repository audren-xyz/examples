/**
 * Protocol-Neutral Arbitrary Solana Program Composition (Zero Lock-In).
 *
 * Audren's shielded pool never restricts which external Solana programs you compose with.
 * This example shows BOTH universal lanes side-by-side:
 * 1. **Direct Escrow CPI (`0x05 ExecViaEscrowMasp` or `0x0D OpenDefiEscrow` -> `0x0E SettleDefiEscrow`):**
 *    For any Solana program whose authority signer is readonly (`isWritable = false`) — e.g.
 *    DEX aggregators, custom AMMs, Kamino `KLend`, or custom settlement contracts (~1.3M CU free).
 * 2. **Seed-Derived 2-Step Disposable Signer (`0x04 SpendMasp` -> target protocol -> sweep `0x03 DepositMasp`):**
 *    For any Solana program whose Anchor IDL declares `#[account(mut)] pub signer: Signer` or
 *    requires multi-instruction setup — e.g. Jupiter Lend Earn, Kamino `KVault`, staking, or
 *    any custom Anchor program (noting that burner address, target program, amounts, and timing
 *    are public on Solana while funding note and output ownership stay shielded).
 */
import assert from "node:assert/strict";
import {
  AudrenWallet,
  DEFAULT_PROGRAM_ID,
  SPL_TOKEN_PROGRAM_ID,
  SUITE_1IN_UNION,
  TKT_FLAGS,
  USDC_MINT,
  WSOL_MINT,
  assetVaultPda,
  associatedTokenAddress,
  base58Encode,
  checkDefiSettlementTxFit,
  computeTicketOpenCtx,
  defiTicketPda,
  deriveDefiBurnerSigner,
  deriveDefiEphemeralRandom,
  encodeDefiRecBundle,
  escrowAuthPda,
  planArbitraryEscrowCpi,
  planEphemeralSignerDefi,
  sha256Slices,
  deriveAssetId,
} from "@audren-xyz/sdk";

const wallet = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x33));
const nf1 = sha256Slices(new TextEncoder().encode("audren-custom-escrow-nf1"));
const ticket = defiTicketPda(DEFAULT_PROGRAM_ID, 0, nf1);
const usdc = { mint: USDC_MINT, decimals: 6 };
const wsol = { mint: WSOL_MINT, decimals: 9 };
const srcAssetId = deriveAssetId(usdc.mint, usdc.decimals);
const dstAssetId = deriveAssetId(wsol.mint, wsol.decimals);
// Everything secret about this swap. The seed derives it again: the output note, the salt of the escrow address, and the key
// that cancels the swap at any time.
const swap = deriveDefiEphemeralRandom(wallet.spendSk, wallet.defiViewKey);
const recBundle = encodeDefiRecBundle(swap);
assert.equal(recBundle.length, 146);

// Lane 1: Direct Escrow CPI against ANY readonly-authority Solana program
const customReadonlyProgram = base58Encode(
  sha256Slices(new TextEncoder().encode("audren-example-custom-solana-program")),
);
const escAuth = escrowAuthPda(DEFAULT_PROGRAM_ID, 0, nf1, swap.escrowSalt).address;
const cpiPlan = planArbitraryEscrowCpi({
  audrenProgramId: DEFAULT_PROGRAM_ID,
  epoch: 0,
  nf1,
  escrowSalt: swap.escrowSalt,
  assets: [usdc, wsol],
  targetProgramId: customReadonlyProgram,
  routerIxData: new Uint8Array([1, 2, 3, 4]),
  remainingAccounts: [
    { pubkey: escAuth, isSigner: false, isWritable: false },
    { pubkey: USDC_MINT, isSigner: false, isWritable: false },
    { pubkey: WSOL_MINT, isSigner: false, isWritable: false },
  ],
});
const fit = checkDefiSettlementTxFit({
  payer: base58Encode(sha256Slices(new TextEncoder().encode("custom-relayer"))),
  nf1,
  escrowSalt: swap.escrowSalt,
  srcAsset: usdc,
  srcTokProg: SPL_TOKEN_PROGRAM_ID,
  dstAsset: wsol,
  dstTokProg: SPL_TOKEN_PROGRAM_ID,
  routerProg: cpiPlan.routerProgramId,
  routerAccs: cpiPlan.remainingAccounts,
  routerIxData: cpiPlan.routerIxData,
});
assert.equal(fit.ok, true);
const domainCtx = computeTicketOpenCtx({
  programId: DEFAULT_PROGRAM_ID,
  epoch: 0,
  suiteId: SUITE_1IN_UNION,
  flags: TKT_FLAGS.REFUND_LEFTOVER,
  nRouter: cpiPlan.remainingAccounts.length,
  targetSeq: 12,
  swapInAmount: 10_000_000n,
  relayerFee: 0n,
  minOut: 50_000_000n,
  expirySlot: 500n,
  srcVault: assetVaultPda(DEFAULT_PROGRAM_ID, 0, srcAssetId).address,
  dstVault: assetVaultPda(DEFAULT_PROGRAM_ID, 0, dstAssetId).address,
  escrowSrcAta: associatedTokenAddress(cpiPlan.escrowAuthority.address, USDC_MINT).address,
  escrowDstAta: associatedTokenAddress(cpiPlan.escrowAuthority.address, WSOL_MINT).address,
  recBundle,
  routerProg: cpiPlan.routerProgramId,
  routerIxHash: cpiPlan.routerIxHash,
  routerAccsHash: cpiPlan.routerAccsHash,
  escrowSalt: swap.escrowSalt,
  cancelHash: swap.cancelHash,
});
assert.equal(domainCtx.length, 32);

// Lane 2: Seed-Derived 2-Step Disposable Signer against ANY Anchor program requiring `#[account(mut)] pub signer`
const customMutableSignerProgram = base58Encode(
  sha256Slices(new TextEncoder().encode("audren-example-custom-anchor-vault")),
);
const ephemeralBurner = deriveDefiBurnerSigner(new Uint8Array(32).fill(0x33), 0n).publicKey;
const ephPlan = planEphemeralSignerDefi({
  protocolName: "Custom Anchor Vault",
  targetProgramId: customMutableSignerProgram,
  ephemeralSigner: ephemeralBurner,
  inputMint: USDC_MINT,
  outputMint: WSOL_MINT,
  amountIn: 10_000_000n,
  minOut: 50_000_000n,
  instructions: [
    {
      programId: customMutableSignerProgram,
      keys: [{ pubkey: ephemeralBurner, isSigner: true, isWritable: true }],
      data: new Uint8Array([9, 8, 7, 6]),
    },
  ],
});
assert.equal(ephPlan.executionLane, "ephemeral-signer");
assert.equal(ephPlan.expectedMinOutMetadata, 50_000_000n);

console.log(
  `[custom-escrow-cpi] OK — directEscrowCpi(target=${customReadonlyProgram}, escrow=${cpiPlan.escrowAuthority.address}, txFit=${fit.wireBytes}B, ticket=${ticket.address}) + ephemeralSigner(target=${customMutableSignerProgram}, seedBurner=${ephemeralBurner})`,
);
