import assert from "node:assert/strict";
import {
  AudrenSwapRouter,
  DEFAULT_PROGRAM_ID,
  SUPPORTED_AGGREGATORS,
  USDC_MINT,
  WSOL_MINT,
  defiTicketPda,
  sha256Slices,
} from "@audren-xyz/sdk";

const router = new AudrenSwapRouter(DEFAULT_PROGRAM_ID);
const nf1 = sha256Slices(new TextEncoder().encode("audren-private-swap-nf1"));
const escrow = router.deriveEscrowAuthority(0, nf1);
const ticket = defiTicketPda(DEFAULT_PROGRAM_ID, 0, nf1);
const quoteUrl = router.buildQuoteUrl({
  venue: "jupiter",
  inputMint: WSOL_MINT,
  outputMint: USDC_MINT,
  amount: 100_000_000n,
  slippageBps: 100,
  userAuthority: escrow.address,
});
assert.equal(SUPPORTED_AGGREGATORS.length, 6);
assert.ok(quoteUrl.includes(WSOL_MINT) && quoteUrl.includes(USDC_MINT));
console.log(
  `[private-swap] OK — 6 aggregators (${SUPPORTED_AGGREGATORS.join(", ")}), ephemeralEscrow=${escrow.address}, heavyDefiTicket=${ticket.address}`,
);
