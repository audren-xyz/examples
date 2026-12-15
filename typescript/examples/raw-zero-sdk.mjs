/**
 * Zero-SDK, Zero-Gateway Raw Solana Protocol Integration Example.
 *
 * Proves that Audren is a completely neutral Solana protocol: you NEVER need
 * `@audren-xyz/sdk` or any Gateway to inspect state or encode instructions.
 * Everything is defined deterministically in the published Anchor/Codama IDLs
 * and `docs/WIRE_STABILITY.md`.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

// Read the published Anchor IDL directly (zero Audren SDK imports!)
const idlPath = fileURLToPath(new URL("../../../audren/idl/audren.anchor.json", import.meta.url));
const idl = JSON.parse(readFileSync(idlPath, "utf8"));

const PROGRAM_ID = idl.address;
assert.equal(PROGRAM_ID, "AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De");
assert.equal(idl.instructions.length, 22);

// Look up instruction tags straight from the published IDL
const tagOf = (name) => {
  const ix = idl.instructions.find((i) => i.name === name);
  assert.ok(ix, `Instruction ${name} missing from IDL`);
  return ix.discriminator[0];
};

// 1. Encode raw `0x03 OpenPage` (page_kind=0 CompactLedgerPage, seq=1) with pure Node Buffer
const openPage = Buffer.alloc(6);
openPage[0] = tagOf("openPage"); // 0x03
openPage[1] = 0;                 // 0 = CompactLedgerPage, 1 = KemPage
openPage.writeUInt32LE(1, 2);    // page_seq = 1
assert.equal(openPage.toString("hex"), "030001000000");

// 2. Encode raw `0x02 Deposit` (1-byte tag + 1-byte flags + 32 B stealth + 16 B blind4 + 8 B amount + 21 B memo = 79 B)
const depositIx = Buffer.alloc(79);
depositIx[0] = tagOf("deposit");         // 0x02
depositIx[1] = 0x01;                     // DEP_FLAG_NATIVE_SOL
depositIx.fill(0xaa, 2, 34);             // 32 B stealth owner
depositIx.fill(0xbb, 34, 50);            // 16 B blind4
depositIx.writeBigUInt64LE(10_000_000n, 50); // 0.01 SOL
depositIx.fill(0xcc, 58, 79);            // 21 B encrypted self-memo
assert.equal(depositIx.length, 79);
assert.equal(depositIx[0], 0x02);
assert.equal(depositIx.readBigUInt64LE(50), 10_000_000n);

// 3. Parse a synthetic 8,384 B `PoolState` header with zero SDK dependencies
const poolBuf = Buffer.alloc(8384);
poolBuf.write("AUDRPOOL", 0, "ascii");
poolBuf[8] = 1;                          // PROTOCOL_VERSION = 1
poolBuf.writeBigUInt64LE(4n, 16);        // next_bundle_idx = 4
assert.equal(poolBuf.subarray(0, 8).toString("ascii"), "AUDRPOOL");
assert.equal(poolBuf.readBigUInt64LE(16), 4n);

console.log(
  `[raw-zero-sdk] OK — Parsed 22 IDL instructions for ${PROGRAM_ID}, encoded raw 0x03 OpenPage (${openPage.length} B) & 0x02 Deposit (${depositIx.length} B) with ZERO SDK & ZERO Gateway`,
);
