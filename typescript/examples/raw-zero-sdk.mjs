/**
 * Zero-SDK, Zero-Gateway Raw Solana Protocol Integration Example.
 *
 * Proves that Audren is a completely neutral Solana protocol: you NEVER need
 * `@audren-xyz/sdk` or any Gateway to inspect state or encode instructions.
 * Everything is defined deterministically in the published Anchor/Codama IDLs,
 * `docs/WIRE_STABILITY.md`, and `crates/audren-core/src/lib.rs`.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

// Canonical KoalaBear field prime (p = 2^31 - 2^24 + 1 = 0x7F000001).
// Every 32-bit little-endian limb in stealth_pk (8 limbs) and blind4 (4 limbs) MUST be < KOALABEAR_P.
const KOALABEAR_P = 0x7f000001;

// Read BOTH published IDLs directly (zero Audren SDK imports!)
const anchorIdlPath = fileURLToPath(new URL("../../../audren/idl/audren.anchor.json", import.meta.url));
const codamaIdlPath = fileURLToPath(new URL("../../../audren/idl/audren.codama.json", import.meta.url));
const anchorIdl = JSON.parse(readFileSync(anchorIdlPath, "utf8"));
const codamaIdl = JSON.parse(readFileSync(codamaIdlPath, "utf8"));

const PROGRAM_ID = anchorIdl.address;
assert.equal(PROGRAM_ID, "AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De");
assert.equal(codamaIdl.program.publicKey, PROGRAM_ID);
assert.equal(anchorIdl.instructions.length, 22);
assert.equal(codamaIdl.program.instructions.length, 22);

// Look up instruction tags straight from BOTH published IDLs and assert byte parity
const tagOf = (name) => {
  const anchorIx = anchorIdl.instructions.find((i) => i.name === name);
  const codamaIx = codamaIdl.program.instructions.find((i) => i.name === name);
  assert.ok(anchorIx, `Instruction ${name} missing from Anchor IDL`);
  assert.ok(codamaIx, `Instruction ${name} missing from Codama IDL`);
  const codamaTag = codamaIx.arguments.find((a) => a.name === "tag")?.defaultValue?.number;
  assert.equal(anchorIx.discriminator[0], codamaTag, `Tag mismatch between Anchor & Codama for ${name}`);
  return anchorIx.discriminator[0];
};

// 1. Encode raw `0x03 OpenPage` (page_kind=0 CompactLedgerPage, seq=1) with pure Node Buffer
const openPage = Buffer.alloc(6);
openPage[0] = tagOf("openPage"); // 0x03
openPage[1] = 0;                 // 0 = CompactLedgerPage, 1 = KemPage
openPage.writeUInt32LE(1, 2);    // page_seq = 1
assert.equal(openPage.toString("hex"), "030001000000");

// 2. Encode raw `0x02 Deposit` using canonical KoalaBear field elements (< 0x7F000001)
// Layout: 1 B tag + 1 B flags + 32 B stealth_pk (8 × u32 LE < p) + 16 B blind4 (4 × u32 LE < p) + 8 B amount + 21 B memo = 79 B
const stealthLimbs = [
  0x11223344, 0x22334455, 0x33445566, 0x44556677,
  0x55667788, 0x66778899, 0x01020304, 0x7effffff,
];
const blindLimbs = [0x0a0b0c0d, 0x1a1b1c1d, 0x2a2b2c2d, 0x3a3b3c3d];

const depositIx = Buffer.alloc(79);
depositIx[0] = tagOf("deposit");         // 0x02
depositIx[1] = 0x01;                     // DEP_FLAG_NATIVE_SOL
stealthLimbs.forEach((limb, idx) => depositIx.writeUInt32LE(limb, 2 + idx * 4));
blindLimbs.forEach((limb, idx) => depositIx.writeUInt32LE(limb, 34 + idx * 4));
depositIx.writeBigUInt64LE(10_000_000n, 50); // 0.01 SOL
depositIx.fill(0x55, 58, 79);            // 21 B encrypted self-memo (ciphertext bytes)

assert.equal(depositIx.length, 79);
assert.equal(depositIx[0], 0x02);
assert.equal(depositIx.readBigUInt64LE(50), 10_000_000n);
// Assert every encoded stealth_pk & blind4 limb is strictly canonical (< KOALABEAR_P)
for (let i = 0; i < 8; i++) {
  assert.ok(depositIx.readUInt32LE(2 + i * 4) < KOALABEAR_P, `stealth_pk limb ${i} must be < KoalaBear prime`);
}
for (let i = 0; i < 4; i++) {
  assert.ok(depositIx.readUInt32LE(34 + i * 4) < KOALABEAR_P, `blind4 limb ${i} must be < KoalaBear prime`);
}

// 3. Parse a synthetic 8,384 B `PoolState` header with zero SDK dependencies
const poolBuf = Buffer.alloc(8384);
poolBuf.write("AUDRPOOL", 0, "ascii");
poolBuf[8] = 1;                          // PROTOCOL_VERSION = 1
poolBuf.writeBigUInt64LE(4n, 16);        // next_bundle_idx = 4
assert.equal(poolBuf.subarray(0, 8).toString("ascii"), "AUDRPOOL");
assert.equal(poolBuf.readBigUInt64LE(16), 4n);

console.log(
  `[raw-zero-sdk] OK — Verified Anchor + Codama IDLs (22 instructions, ${PROGRAM_ID}), encoded canonical 0x03 OpenPage (${openPage.length} B) & 0x02 Deposit (${depositIx.length} B, all KoalaBear limbs < 0x7F000001) with ZERO SDK & ZERO Gateway`,
);
