/**
 * Lending on Kamino from the vault, as an example for any Solana lending or yield protocol.
 *
 * 1. Kamino Lending (KLend) accepts a read-only owner, so the Audren escrow calls it directly: `0x0D OpenDefiEscrow` locks
 *    the USDC, `0x0E SettleDefiEscrow` supplies it and puts the share tokens back into the vault as a private note.
 * 2. Kamino Vaults (KVault) want an owner that can pay, which the escrow is not. The SDK only describes that step
 *    (`instructionsBuilt: false`): build it with Kamino's own SDK and sign with a one-time key made from the seed. That
 *    key's address, the vault, the amounts and the times are public; which vault they came from and go back to is not.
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
  utf8,
} from "@audren-xyz/sdk";

const madeUp = (name) => sha256Slices(utf8(name));
const address = (name) => base58Encode(madeUp(name));

const masterSeed = new Uint8Array(32).fill(0x52);
const wallet = AudrenWallet.fromSeed(masterSeed);
const kamino = new KaminoPrivateClient(DEFAULT_PROGRAM_ID);
const usdc = { mint: USDC_MINT, decimals: 6 };
const shares = { mint: address("share token of the reserve"), decimals: 6 };
const reserveAccounts = {
  reserve: address("reserve"),
  lendingMarket: address("market"),
  lendingMarketAuthority: address("market authority"),
  liquidity: usdc,
  reserveLiquiditySupply: address("reserve supply"),
  collateral: shares,
};

// 1. Supply 50 USDC. `nf1` is the nullifier of the note that pays, `swap` holds everything secret about this one trade.
const nf1 = madeUp("nullifier of the note that pays");
const swap = deriveDefiEphemeralRandom(wallet.spendSk, wallet.defiViewKey);
const supply = kamino.buildDirectEscrowSupply({ epoch: 0, nf1, escrowSalt: swap.escrowSalt, reserveAccounts, liquidityAmount: 50_000_000n });
assert.equal(supply.routerProgramId, KaminoPrivateClient.KLEND_PROGRAM_ID);
assert.equal(supply.remainingAccounts.length, 12);
assert.equal(supply.remainingAccounts[0].isWritable, false);

// The spend proof covers this hash, so a relayer can change neither the route nor the minimum output.
const vaultOf = (asset) => assetVaultPda(DEFAULT_PROGRAM_ID, 0, deriveAssetId(asset.mint, asset.decimals)).address;
const escrowAta = (asset) => associatedTokenAddress(supply.escrowAuthority.address, asset.mint).address;
const openCtx = computeTicketOpenCtx({
  epoch: 0,
  suiteId: SUITE_1IN_UNION,
  flags: TKT_FLAGS.REFUND_LEFTOVER,
  nRouter: supply.remainingAccounts.length,
  targetSeq: 24,
  swapInAmount: 50_000_000n,
  relayerFee: 0n,
  minOut: 49_000_000n,
  expirySlot: 600n,
  srcVault: vaultOf(usdc),
  dstVault: vaultOf(shares),
  escrowSrcAta: escrowAta(usdc),
  escrowDstAta: escrowAta(shares),
  recBundle: encodeDefiRecBundle(swap),
  routerProg: supply.routerProgramId,
  routerIxHash: supply.routerIxHash,
  routerAccsHash: supply.routerAccsHash,
  escrowSalt: swap.escrowSalt,
  cancelHash: swap.cancelHash,
});
assert.equal(openCtx.length, 32);

// KLend wants its reserve refreshed in the same transaction. Check the size before any money is locked.
const refresh = kamino.buildRefreshReserveInstruction({ reserve: reserveAccounts.reserve, lendingMarket: reserveAccounts.lendingMarket });
const fit = checkDefiSettlementTxFit({
  payer: address("relayer"),
  nf1,
  escrowSalt: swap.escrowSalt,
  srcAsset: usdc,
  srcTokProg: SPL_TOKEN_PROGRAM_ID,
  dstAsset: shares,
  dstTokProg: SPL_TOKEN_PROGRAM_ID,
  routerProg: supply.routerProgramId,
  routerAccs: supply.remainingAccounts,
  routerIxData: supply.routerIxData,
  prependInstructions: [refresh],
});
assert.equal(fit.ok, true);

// The way back: another note pays with the share tokens and gets USDC.
const back = kamino.buildDirectEscrowRedeem({
  epoch: 0,
  nf1: madeUp("nullifier of the share note"),
  escrowSalt: deriveDefiEphemeralRandom(wallet.spendSk, wallet.defiViewKey).escrowSalt,
  reserveAccounts,
  collateralAmount: 49_000_000n,
});
assert.equal(back.remainingAccounts.length, 12);
assert.notEqual(back.escrowAuthority.address, supply.escrowAuthority.address);

// 2. A Kamino vault, through a one-time key.
const oneTimeKey = deriveDefiBurnerSigner(masterSeed, 0n).publicKey;
const vaultDeposit = kamino.planPrivateVaultDeposit({
  epoch: 0,
  nf1,
  vaultAddress: "8AMY55aBV8JboErk4H4hzCsiApnxKxnFtpKi9t8qMTH",
  depositMint: USDC_MINT,
  shareMint: "FFC3xZPuie63y2iq7WFz8JQg9Dxa5E1kn8FDQpE3GJ31",
  amount: 50_000_000n,
  minSharesOut: 49_000_000n,
  ephemeralSigner: oneTimeKey,
});
assert.equal(vaultDeposit.programId, KaminoPrivateClient.KVAULT_PROGRAM_ID);
assert.equal(vaultDeposit.instructionsBuilt, false);

console.log(`[kamino-private-defi] OK: supply and redeem through escrow ${supply.escrowAuthority.address}, settlement of ${fit.wireBytes} B`);
