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
const KOALABEAR_P = 0x7f000001;

// Read BOTH published IDLs directly (zero Audren SDK imports!)
const anchorIdlPath = fileURLToPath(new URL("../../../audren/idl/audren.anchor.json", import.meta.url));
const codamaIdlPath = fileURLToPath(new URL("../../../audren/idl/audren.codama.json", import.meta.url));
const anchorIdl = JSON.parse(readFileSync(anchorIdlPath, "utf8"));
const codamaIdl = JSON.parse(readFileSync(codamaIdlPath, "utf8"));

const PROGRAM_ID = anchorIdl.address;
assert.equal(PROGRAM_ID, "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt");
assert.equal(codamaIdl.program.publicKey, PROGRAM_ID);
assert.equal(anchorIdl.instructions.length, 22);
assert.equal(codamaIdl.program.instructions.length, 22);

const tagOf = (name) => {
  const anchorIx = anchorIdl.instructions.find((i) => i.name === name);
  const codamaIx = codamaIdl.program.instructions.find((i) => i.name === name);
  assert.ok(anchorIx, `Instruction ${name} missing from Anchor IDL`);
  assert.ok(codamaIx, `Instruction ${name} missing from Codama IDL`);
  const codamaTag = codamaIx.arguments.find((a) => a.name === "tag")?.defaultValue?.number;
  assert.equal(anchorIx.discriminator[0], codamaTag, `Tag mismatch between Anchor & Codama for ${name}`);
  return anchorIx.discriminator[0];
};

// 1. Encode raw `0x0B InitLeafPage` (epoch=0, page_id=1, canonical PDA bump=255) with pure Node Buffer
const initLeafPage = Buffer.alloc(10);
initLeafPage[0] = tagOf("initLeafPage"); // 0x0B
initLeafPage.writeUInt32LE(0, 1);        // epoch = 0
initLeafPage.writeUInt32LE(1, 5);        // page_id = 1
initLeafPage[9] = 255;                   // canonical bump
assert.equal(initLeafPage.toString("hex"), "0b0000000001000000ff");

// 2. Verify exact 0x03 DepositMasp account ordering in Anchor IDL & encode canonical KoalaBear limbs (< 0x7F000001)
// Base Native SOL account order (indices 0..=7): depositor, maspPool, rootHist, poolConfig, assetVault, vaultAuth, systemProgram, leafPage
// For SPL/Token-2022 deposits, insert [userAta (w), vaultAta (w), mint (r), tokenProgram (r)] after systemProgram and before leafPage.
const depositIdl = anchorIdl.instructions.find((i) => i.name === "depositMasp");
assert.deepEqual(
  depositIdl.accounts.map((a) => a.name),
  ["depositor", "maspPool", "rootHist", "poolConfig", "assetVault", "vaultAuth", "systemProgram", "leafPage"],
);
// Layout: tag(1) + flags(1) + gross_amount(8) + owner_pk(32) + rho(32) = 74 B
const ownerLimbs = [0x11223344, 0x22334455, 0x33445566, 0x44556677, 0x55667788, 0x66778899, 0x01020304, 0x7effffff];
const rhoLimbs = [0x0a0b0c0d, 0x1a1b1c1d, 0x2a2b2c2d, 0x3a3b3c3d, 0x4a4b4c4d, 0x5a5b5c5d, 0x6a6b6c6d, 0x7a7b7c7d];
const depositIx = Buffer.alloc(74);
depositIx[0] = tagOf("depositMasp"); // 0x03
depositIx[1] = 0x00;                 // flags
depositIx.writeBigUInt64LE(10_000_000n, 2); // 0.01 SOL
ownerLimbs.forEach((limb, idx) => depositIx.writeUInt32LE(limb, 10 + idx * 4));
rhoLimbs.forEach((limb, idx) => depositIx.writeUInt32LE(limb, 42 + idx * 4));
for (let i = 0; i < 8; i++) {
  assert.ok(depositIx.readUInt32LE(10 + i * 4) < KOALABEAR_P);
  assert.ok(depositIx.readUInt32LE(42 + i * 4) < KOALABEAR_P);
}

// 3. Encode raw `0x16 PinCheckpoint` (1 B) and verify resumable tags `0x13`/`0x14`/`0x15` directly from both IDLs
assert.equal(tagOf("startResumableSpend"), 0x13);
assert.equal(tagOf("finishResumableSpend"), 0x14);
assert.equal(tagOf("closeProofState"), 0x15);
const pinCkptIx = Buffer.from([tagOf("pinCheckpoint")]);
assert.equal(pinCkptIx.toString("hex"), "16");

// 4. Parse a synthetic 8,432 B `MaspPool` (`AUDRMSP1`) header with zero SDK dependencies
const poolBuf = Buffer.alloc(8432);
poolBuf.write("AUDRMSP1", 0, "ascii");
poolBuf.writeUInt32LE(0, 8);  // epoch = 0
poolBuf.writeUInt32LE(4, 16); // next_seq = 4
poolBuf.writeUInt32LE(2, 32); // nf_count = 2
assert.equal(poolBuf.subarray(0, 8).toString("ascii"), "AUDRMSP1");
assert.equal(poolBuf.readUInt32LE(16), 4);
assert.equal(poolBuf.readUInt32LE(32), 2);

console.log(
  `[raw-zero-sdk] OK — Verified Anchor + Codama IDLs (22 instructions, ${PROGRAM_ID}), encoded 0x0B InitLeafPage (${initLeafPage.length} B), 0x03 DepositMasp (${depositIx.length} B), & 0x16 PinCheckpoint (1 B) with ZERO SDK & ZERO Gateway`,
);
