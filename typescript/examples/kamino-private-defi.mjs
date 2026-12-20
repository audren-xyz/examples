/**
 * Optional Reference Example: Private Kamino Finance (`KLend` Direct CPI + `KVault` Planning).
 *
 * Demonstrates BOTH composable Audren lanes on Kamino Finance — illustrating how any
 * Solana lending or yield protocol plugs into Audren with zero protocol lock-in:
 * 1. **Kamino Lending (`KLend2g…`) — Direct Escrow CPI (`0x0D OpenDefiEscrow` -> `0x0E SettleDefiEscrow`):**
 *    `depositReserveLiquidity` and `redeemReserveCollateral` take a readonly `owner` signer,
 *    so Audren's readonly `escrow_auth` PDA invokes `KLend` directly with ~1.33M CU free
 *    (prepending permissionless `buildRefreshReserveInstruction` in TX 2 right before `ixSettleDefiEscrow`)
 *    and shields the resulting cToken / underlying asset back into your Private Vault.
 * 2. **Kamino Vaults (`KvauGM…`) — Seed-Derived 2-Step Disposable Signer Planning Metadata:**
 *    `KVault::deposit` declares `#[account(mut)] pub user: Signer`, so `planPrivateVaultDeposit/Withdraw`
 *    returns planning metadata (`instructionsBuilt: false`) to pair with Kamino's vault SDK on a
 *    seed-derived disposable signer (`deriveDefiBurnerSigner`), followed by reading exact minted `kShares`
 *    and sweeping 100% into `0x03 DepositMasp` + `CloseAccount`. Note that burner address, vault,
 *    amounts, and timing are public on Solana while funding note and output ownership stay shielded.
 */
import assert from "node:assert/strict";
import {
  AudrenWallet,
  DEFAULT_PROGRAM_ID,
  KaminoPrivateClient,
  SPL_TOKEN_PROGRAM_ID,
  SUITE_1IN_UNION,
  TKT_FLAGS,
  USDC_MINT,
  assetVaultPda,
  associatedTokenAddress,
  base58Encode,
  checkDefiSettlementTxFit,
  computeTicketOpenCtx,
  deriveAssetId,
  deriveDefiBurnerSigner,
  deriveDefiEphemeralRandom,
  encodeDefiRecBundle,
  sha256Slices,
} from "@audren-xyz/sdk";

const kamino = new KaminoPrivateClient(DEFAULT_PROGRAM_ID);
const wallet = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x52));
const nf1Supply = sha256Slices(new TextEncoder().encode("audren-kamino-klend-supply-nf1"));
const nf1Redeem = sha256Slices(new TextEncoder().encode("audren-kamino-klend-redeem-nf1"));

// 1. Kamino Lending (`KLend`) Direct Escrow CPI — exact 12-account supply & redeem!
const cUsdcMint = base58Encode(sha256Slices(new TextEncoder().encode("kamino-klend-cusdc-mint")));
const reserveAccounts = {
  reserve: base58Encode(sha256Slices(new TextEncoder().encode("kamino-klend-usdc-reserve"))),
  lendingMarket: base58Encode(sha256Slices(new TextEncoder().encode("kamino-klend-main-market"))),
  lendingMarketAuthority: base58Encode(sha256Slices(new TextEncoder().encode("kamino-klend-market-auth"))),
  reserveLiquidityMint: USDC_MINT,
  reserveLiquiditySupply: base58Encode(sha256Slices(new TextEncoder().encode("kamino-klend-usdc-supply"))),
  reserveCollateralMint: cUsdcMint,
};

const supplyCpi = kamino.buildDirectEscrowSupply({
  epoch: 0,
  nf1: nf1Supply,
  reserveAccounts,
  liquidityAmount: 50_000_000n, // 50 USDC
});
assert.equal(supplyCpi.executionLane, "direct-escrow-cpi");
assert.equal(supplyCpi.routerProgramId, KaminoPrivateClient.KLEND_PROGRAM_ID);
assert.equal(supplyCpi.remainingAccounts.length, 12);
assert.equal(supplyCpi.remainingAccounts[0].isWritable, false);

// Bind KLend supply CPI straight into Audren's 0x0D OpenDefiEscrow domain context
const recBundle = encodeDefiRecBundle(deriveDefiEphemeralRandom(wallet.spendSk, wallet.defiViewKey));
const usdcAssetId = deriveAssetId(USDC_MINT);
const cUsdcAssetId = deriveAssetId(cUsdcMint);
const openCtx = computeTicketOpenCtx({
  programId: DEFAULT_PROGRAM_ID,
  epoch: 0,
  suiteId: SUITE_1IN_UNION,
  flags: TKT_FLAGS.REFUND_LEFTOVER,
  nRouter: supplyCpi.remainingAccounts.length,
  targetSeq: 24,
  swapInAmount: 50_000_000n,
  relayerFee: 0n,
  minOut: 49_000_000n,
  expirySlot: 600n,
  srcVault: assetVaultPda(DEFAULT_PROGRAM_ID, 0, usdcAssetId).address,
  dstVault: assetVaultPda(DEFAULT_PROGRAM_ID, 0, cUsdcAssetId).address,
  escrowSrcAta: associatedTokenAddress(supplyCpi.escrowAuthority.address, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address,
  escrowDstAta: associatedTokenAddress(supplyCpi.escrowAuthority.address, cUsdcMint, SPL_TOKEN_PROGRAM_ID).address,
  recBundle,
  routerProg: supplyCpi.routerProgramId,
  routerIxHash: supplyCpi.routerIxHash,
  routerAccsHash: supplyCpi.routerAccsHash,
});
assert.equal(openCtx.length, 32);

const refreshIx = kamino.buildRefreshReserveInstruction({
  reserve: reserveAccounts.reserve,
  lendingMarket: reserveAccounts.lendingMarket,
});
assert.equal(refreshIx.keys.length, 6);
const fit = checkDefiSettlementTxFit({
  payer: base58Encode(sha256Slices(new TextEncoder().encode("kamino-relayer"))),
  nf1: nf1Supply,
  srcMint: USDC_MINT,
  srcTokProg: SPL_TOKEN_PROGRAM_ID,
  dstMint: cUsdcMint,
  dstTokProg: SPL_TOKEN_PROGRAM_ID,
  routerProg: supplyCpi.routerProgramId,
  routerAccs: supplyCpi.remainingAccounts,
  routerIxData: supplyCpi.routerIxData,
  prependInstructions: [refreshIx],
});
assert.equal(fit.ok, true);

// Exit lifecycle: redeem shielded cUSDC back into shielded USDC via Direct Escrow CPI
const redeemCpi = kamino.buildDirectEscrowRedeem({
  epoch: 0,
  nf1: nf1Redeem,
  reserveAccounts,
  collateralAmount: 49_000_000n,
});
assert.equal(redeemCpi.executionLane, "direct-escrow-cpi");
assert.equal(redeemCpi.remainingAccounts.length, 12);

// 2. Kamino Vaults (`KVault`) — live Mainnet program ID (`KvauGM…`) planning metadata for seed-derived burner
const ephemeralSigner = deriveDefiBurnerSigner(new Uint8Array(32).fill(0x52), 0n).publicKey;
const kvDeposit = kamino.planPrivateVaultDeposit({
  epoch: 0,
  nf1: nf1Supply,
  vaultAddress: "8AMY55aBV8JboErk4H4hzCsiApnxKxnFtpKi9t8qMTH", // Mainnet Kamino Prime USDC Vault
  depositMint: USDC_MINT,
  shareMint: "FFC3xZPuie63y2iq7WFz8JQg9Dxa5E1kn8FDQpE3GJ31",
  amount: 50_000_000n,
  minSharesOut: 49_000_000n,
  ephemeralSigner,
});
const kvWithdraw = kamino.planPrivateVaultWithdraw({
  epoch: 0,
  nf1: nf1Redeem,
  vaultAddress: "8AMY55aBV8JboErk4H4hzCsiApnxKxnFtpKi9t8qMTH",
  shareMint: "FFC3xZPuie63y2iq7WFz8JQg9Dxa5E1kn8FDQpE3GJ31",
  withdrawMint: USDC_MINT,
  sharesAmount: 49_000_000n,
  minUnderlyingOut: 48_500_000n,
  ephemeralSigner,
});
assert.equal(kvDeposit.executionLane, "ephemeral-signer");
assert.equal(kvWithdraw.executionLane, "ephemeral-signer");
assert.equal(kvDeposit.instructionsBuilt, false);
assert.equal(kvDeposit.programId, KaminoPrivateClient.KVAULT_PROGRAM_ID);

console.log(
  `[kamino-private-defi] OK — KLend direct-escrow-cpi (${KaminoPrivateClient.KLEND_PROGRAM_ID}, 12 accs + 6-acc refreshReserve, txFit=${fit.wireBytes}B/${fit.uniqueAccounts}accs, escrow=${supplyCpi.escrowAuthority.address}) + KVault planning metadata (${KaminoPrivateClient.KVAULT_PROGRAM_ID}, seedBurner=${ephemeralSigner})`,
);
