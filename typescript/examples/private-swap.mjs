import assert from "node:assert/strict";
import { AudrenSwapRouter, DEFAULT_PROGRAM_ID, SUPPORTED_AGGREGATORS, USDC_MINT, WSOL_MINT } from "@audren-xyz/sdk";

const router = new AudrenSwapRouter(DEFAULT_PROGRAM_ID);
const { shard, escrow } = router.pickEscrowShard(7);
for (const venue of SUPPORTED_AGGREGATORS) {
  const url = router.buildQuoteUrl({ venue, inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: 1_000_000_000n, slippageBps: 50, userAuthority: escrow.address });
  assert.ok(url.startsWith("https://"));
}
console.log(`[private-swap] OK — 6 DEX aggregators planned on escrow shard #${shard} (${escrow.address})`);
