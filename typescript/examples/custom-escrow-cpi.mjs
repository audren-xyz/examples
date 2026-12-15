import assert from "node:assert/strict";
import { DEFAULT_PROGRAM_ID, ESCROW_FLAGS, computeEscrowCtxHash, escrowPda } from "@audren-xyz/sdk";

const esc = escrowPda(DEFAULT_PROGRAM_ID, 11);
const h = computeEscrowCtxHash(ESCROW_FLAGS.FEE_ON_OUTPUT | ESCROW_FLAGS.REFUND_LEFTOVER, new Uint8Array(183));
assert.equal(h.length, 32);
console.log(`[custom-escrow-cpi] OK — custom 0x0A ExecViaEscrow shard #11=${esc.address}`);
