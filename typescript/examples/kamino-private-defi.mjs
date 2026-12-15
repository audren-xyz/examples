import assert from "node:assert/strict";
import { DEFAULT_PROGRAM_ID, KaminoPrivateClient, USDC_MINT, WSOL_MINT } from "@audren-xyz/sdk";

const kamino = new KaminoPrivateClient(DEFAULT_PROGRAM_ID);
const plan = kamino.planPrivateLendingSupply({
  reserveAddress: WSOL_MINT, liquidityMint: USDC_MINT, collateralMint: WSOL_MINT,
  amount: 500_000_000n, minCollateralOut: 495_000_000n, shard: 4,
});
assert.equal(plan.escrowShard, 4);
console.log(`[kamino-private-defi] OK — Kamino supply planned via shard #${plan.escrowShard} (${plan.escrowPda})`);
