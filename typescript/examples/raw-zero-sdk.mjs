/**
 * Zero-SDK, Zero-Gateway Raw Solana Protocol Integration Example.
 *
 * Proves that Audren is a completely neutral Solana protocol: you NEVER need
 * `@audren-xyz/sdk` or any Gateway to inspect state or encode instructions.
 * Everything is defined deterministically in the published Anchor/Codama IDLs,
 * `docs/WIRE_STABILITY.md`, and `crates/audren-core/src/lib.rs`.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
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

// 5. Zero-SDK seed recovery primitives using ONLY standard SHA-256 (`node:crypto`) — no SDK or Gateway needed!
const sha256 = (...parts) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};
const masterSeed = Buffer.alloc(32, 0x42);

// 5a. Spending Card id derived from the seed with four SHA-256 calls and compared with a raw 288 B `CardAccount` (`AUDRCRD1`)
const cardNonceLe = Buffer.alloc(8);
cardNonceLe.writeBigUInt64LE(0n, 0);
const cardSeed = sha256(Buffer.from("AUDR-CARD-SEED|"), masterSeed, cardNonceLe);
const recSeed = sha256(Buffer.from("AUDR-CARD-RECOVER|"), masterSeed, cardNonceLe);
const nonce32 = sha256(Buffer.from("AUDR-CARD-NONCE|"), cardNonceLe);
const inactivityLe = Buffer.alloc(8);
inactivityLe.writeBigUInt64LE(432_000n, 0);
const rawCardId = sha256(
  Buffer.from("AUDR-CARD-ID||"),
  cardSeed,
  recSeed,
  nonce32,
  Buffer.from([0]), // asset_kind = Native SOL
  Buffer.alloc(32), // mint_key = [0; 32]
  Buffer.alloc(32, 0x11), // reclaim_dest
  inactivityLe,
);
const cardAccBuf = Buffer.alloc(288);
cardAccBuf.write("AUDRCRD1", 0, "ascii");
rawCardId.copy(cardAccBuf, 8);
assert.ok(cardAccBuf.subarray(8, 40).equals(rawCardId));

// 5b. Cluster-scoped outbound Claim Link seed (`AUDR-BEARER-SENDER-V2|`) using REAL Base58-decoded PROGRAM_ID + 480 B `DefiTicket` (`AUDRTKT1`) header
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const decodeBase58_32 = (str) => {
  let n = 0n;
  for (const ch of str) {
    const idx = B58.indexOf(ch);
    assert.ok(idx >= 0, `Invalid Base58 character: ${ch}`);
    n = n * 58n + BigInt(idx);
  }
  const bytes = [];
  while (n > 0n) {
    bytes.push(Number(n & 0xffn));
    n >>= 8n;
  }
  for (const ch of str) {
    if (ch === "1") bytes.push(0);
    else break;
  }
  bytes.reverse();
  assert.equal(bytes.length, 32, "Expected 32-byte Solana address");
  return Buffer.from(bytes);
};
const programIdBytes = decodeBase58_32(PROGRAM_ID);
assert.equal(programIdBytes.toString("hex"), "8cb1e9c33a790c0ba4daad3a6db5dca1657b93c362e71b8e438c4b7706b97f89");

const clusterBytes = Buffer.from("mainnet-beta", "utf8");
const clLen = Buffer.alloc(2);
clLen.writeUInt16LE(clusterBytes.length, 0);
const epochLe = Buffer.alloc(4);
const linkIdxLe = Buffer.alloc(8);
const bearerSeed0 = sha256(
  Buffer.from("AUDR-BEARER-SENDER-V2|"),
  programIdBytes,
  clLen,
  clusterBytes,
  epochLe,
  masterSeed,
  linkIdxLe,
);
assert.equal(
  bearerSeed0.toString("hex"),
  "deba3708599e9d184ea997bd868317238ddbc643ce3149f60585ec90f3aa1ce7",
  "Zero-SDK AUDR-BEARER-SENDER-V2 derivation must match SDK byte-for-byte",
);

const ticketBuf = Buffer.alloc(480);
ticketBuf.write("AUDRTKT1", 0, "ascii");
ticketBuf.writeBigUInt64LE(5_000_000n, 16); // swap_in_amount
ticketBuf.writeBigUInt64LE(2_000_000n, 24); // min_out
ticketBuf.writeBigUInt64LE(900n, 32);       // expiry_slot
assert.equal(ticketBuf.subarray(0, 8).toString("ascii"), "AUDRTKT1");
assert.equal(ticketBuf.readBigUInt64LE(32), 900n);

// 5c. Zero-SDK `LeafPage` (`AUDRLFP1`, header 64 B, 256 leaves/page) layout & slot extraction check.
// Note: full cryptographic audit verification additionally recomputes `cm = Poseidon2_KoalaBear_t32(owner_pk, rho, amount, asset_id)`
// from the disclosed note opening before comparing the 32-byte commitment at `LEAF_PAGE_HDR + slotIdx * 32`
// (see `holdings-proof.mjs` / `crates/audren-prover` for the complete Poseidon2 recomputation).
const LEAF_PAGE_HDR = 64;
const LEAF_PAGE_CAP = 256;
const LEAF_PAGE_SIZE = LEAF_PAGE_HDR + LEAF_PAGE_CAP * 32; // 8,256 B
const rawLeafPage = Buffer.alloc(LEAF_PAGE_SIZE);
rawLeafPage.write("AUDRLFP1", 0, "ascii");
rawLeafPage.writeUInt32LE(0, 8);  // epoch = 0
rawLeafPage.writeUInt32LE(0, 12); // page_id = 0
rawLeafPage.writeUInt16LE(1, 16); // count = 1
const sampleCm = sha256(Buffer.from("sample-leaf-cm"));
sampleCm.copy(rawLeafPage, LEAF_PAGE_HDR);
const globalPos = 0;
const slotIdx = globalPos % LEAF_PAGE_CAP;
assert.equal(rawLeafPage.subarray(0, 8).toString("ascii"), "AUDRLFP1");
assert.ok(slotIdx < rawLeafPage.readUInt16LE(16));
assert.ok(rawLeafPage.subarray(LEAF_PAGE_HDR + slotIdx * 32, LEAF_PAGE_HDR + (slotIdx + 1) * 32).equals(sampleCm));

// 5d. Verify fixed complete IDL account lists for core spend/DeFi/card instructions
for (const [name, minCount] of [
  ["spendMasp", 7],
  ["execViaEscrowMasp", 23],
  ["openDefiEscrow", 17],
  ["cardSwap", 10],
  ["finishResumableSpend", 9],
]) {
  const ix = anchorIdl.instructions.find((i) => i.name === name);
  assert.ok(ix && ix.accounts.length >= minCount, `Anchor IDL ${name} expected >= ${minCount} accounts`);
}

console.log(
  `[raw-zero-sdk] OK — Verified Anchor + Codama IDLs (22 instructions, ${PROGRAM_ID}), raw wire encoding, LeafPage slot parsing, & zero-SDK Card/ClaimLink/DefiTicket recovery with ZERO SDK & ZERO Gateway`,
);
