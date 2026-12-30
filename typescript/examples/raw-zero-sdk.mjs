/**
 * Audren without its SDK and without a gateway: only the published IDLs, SHA-256 and Node's Buffer.
 * It encodes instructions, reads accounts, and derives a Card and a claim link from the wallet seed.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const readIdl = (name) => JSON.parse(readFileSync(new URL(`../../../audren/idl/${name}`, import.meta.url), "utf8"));
const anchorIdl = readIdl("audren.anchor.json");
const codamaIdl = readIdl("audren.codama.json");

const sha256 = (...parts) => parts.reduce((h, part) => h.update(part), createHash("sha256")).digest();
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(n); return b; };
const text = (s) => Buffer.from(s, "utf8");
const base58Decode = (s) => {
  let n = 0n;
  for (const ch of s) n = n * 58n + BigInt("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".indexOf(ch));
  return Buffer.from(n.toString(16).padStart(64, "0"), "hex");
};

// ---------------------------------------------------------------------------
// 1. The IDLs: both name the same program, instructions and tags
// ---------------------------------------------------------------------------
const PROGRAM_ID = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt";
assert.equal(anchorIdl.address, PROGRAM_ID);
assert.equal(codamaIdl.program.publicKey, PROGRAM_ID);
const tagOf = (name) => {
  const [tag] = anchorIdl.instructions.find((ix) => ix.name === name).discriminator;
  const other = codamaIdl.program.instructions.find((ix) => ix.name === name).arguments.find((a) => a.name === "tag");
  assert.equal(other.defaultValue.number, tag, name);
  return tag;
};
assert.equal(codamaIdl.program.instructions.length, anchorIdl.instructions.length);
for (const { name } of anchorIdl.instructions) tagOf(name);

// ---------------------------------------------------------------------------
// 2. Encode instructions
// ---------------------------------------------------------------------------
// `0x0B InitLeafPage`: tag, epoch, page id, PDA bump
const initLeafPage = Buffer.concat([Buffer.from([tagOf("initLeafPage")]), u32(0), u32(1), Buffer.from([255])]);
assert.equal(initLeafPage.toString("hex"), "0b0000000001000000ff");

// `0x03 DepositMasp` of 0.01 SOL: tag, flags, amount, owner key, note randomness. Keys are 8 numbers below the field prime.
// A token deposit adds [user token account, vault token account, mint, token program] in front of `leafPage`.
assert.deepEqual(
  anchorIdl.instructions.find((ix) => ix.name === "depositMasp").accounts.map((a) => a.name),
  ["depositor", "maspPool", "rootHist", "poolConfig", "assetVault", "vaultAuth", "systemProgram", "leafPage"],
);
const FIELD_PRIME = 0x7f000001;
const ownerPk = [0x11223344, 0x22334455, 0x33445566, 0x44556677, 0x55667788, 0x66778899, 0x01020304, 0x7effffff];
const rho = [0x0a0b0c0d, 0x1a1b1c1d, 0x2a2b2c2d, 0x3a3b3c3d, 0x4a4b4c4d, 0x5a5b5c5d, 0x6a6b6c6d, 0x7a7b7c7d];
assert.ok([...ownerPk, ...rho].every((n) => n < FIELD_PRIME));
const deposit = Buffer.concat([Buffer.from([tagOf("depositMasp"), 0]), u64(10_000_000n), ...ownerPk.map(u32), ...rho.map(u32)]);
assert.equal(deposit.length, 74);

// ---------------------------------------------------------------------------
// 3. Read accounts, here made up. Every account starts with 8 letters that name its type and layout.
// ---------------------------------------------------------------------------
const pool = Buffer.alloc(8_432);
pool.write("AUDRMSP2", 0, "ascii");
pool.writeUInt32LE(4, 16);
pool.writeUInt32LE(2, 32);
const readPool = (data) => {
  assert.equal(data.toString("ascii", 0, 8), "AUDRMSP2");
  return { epoch: data.readUInt32LE(8), notes: data.readUInt32LE(16), spent: data.readUInt32LE(32) };
};
assert.deepEqual(readPool(pool), { epoch: 0, notes: 4, spent: 2 });

// The commitment of the note at `position`: 256 to a page, after a header of 64 bytes. To check a payment, compute the
// commitment from its receipt (Poseidon2, see `holdings-proof.mjs`) and compare.
const leafPage = Buffer.alloc(64 + 256 * 32);
leafPage.write("AUDRLFP2", 0, "ascii");
leafPage.writeUInt16LE(1, 16);
sha256(text("a commitment")).copy(leafPage, 64);
const commitmentAt = (page, position) => {
  assert.equal(page.toString("ascii", 0, 8), "AUDRLFP2");
  const slot = position % 256;
  assert.ok(slot < page.readUInt16LE(16), "no note there yet");
  return page.subarray(64 + slot * 32, 96 + slot * 32);
};
assert.deepEqual(commitmentAt(leafPage, 0), sha256(text("a commitment")));
assert.throws(() => commitmentAt(leafPage, 1));

// ---------------------------------------------------------------------------
// 4. Find a Card with nothing but the seed
// ---------------------------------------------------------------------------
const masterSeed = Buffer.alloc(32, 0x42);
const programId = base58Decode(PROGRAM_ID);
const mainnet = base58Decode("5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"); // genesis hash
const terms = { assetKind: 0, mint: Buffer.alloc(32), reclaimDest: Buffer.alloc(32, 0x11), inactivitySlots: 432_000n };

// The Card's id covers program, cluster, keys and terms.
const cardId = (number) =>
  sha256(
    text("AUDR-CARD-ID2|"),
    programId,
    mainnet,
    sha256(text("AUDR-CARD-SEED|"), masterSeed, u64(number)),
    sha256(text("AUDR-CARD-RECOVER|"), masterSeed, u64(number)),
    sha256(text("AUDR-CARD-NONCE|"), u64(number)),
    Buffer.from([terms.assetKind]),
    terms.mint,
    terms.reclaimDest,
    u64(terms.inactivitySlots),
  );
const xor = (a, b) => a.map((byte, i) => byte ^ b[i]);
const pad = (id) => sha256(text("AUDR-CARD-HINT|"), masterSeed, id);

// The account holds the id at 8 and, at 288, the Card's random number, encrypted for the owner of the seed.
const number = 0x1234_5678_9abc_def0n;
const cardAccount = Buffer.alloc(304);
cardAccount.write("AUDRCRD2", 0, "ascii");
cardId(number).copy(cardAccount, 8);
xor(u64(number), pad(cardId(number))).copy(cardAccount, 288);
pad(cardId(number)).copy(cardAccount, 296, 8, 16);
// The SDK derives the same two values.
assert.equal(cardId(number).toString("hex"), "3b768ebeb0300d568c54f8a204f569f80fe62f934c0de1f831bf2cb21bdd32ee");
assert.equal(cardAccount.toString("hex", 288), "439dc771cdb04405ce8139451613d45e");

const openCard = (data) => {
  const id = data.subarray(8, 40);
  const mask = pad(id);
  if (!mask.subarray(8, 16).equals(data.subarray(296, 304))) return null; // somebody else's Card
  const found = xor(data.subarray(288, 296), mask).readBigUInt64LE();
  return cardId(found).equals(id) ? found : null;
};
assert.equal(openCard(cardAccount), number);
assert.equal(openCard(Buffer.concat([cardAccount.subarray(0, 303), Buffer.from([cardAccount[303] ^ 1])])), null);

// ---------------------------------------------------------------------------
// 5. The secret of claim link 0, the same the SDK derives
// ---------------------------------------------------------------------------
const cluster = text("mainnet-beta");
const linkSecret = sha256(text("AUDR-BEARER-SENDER-V3|"), programId, u16(cluster.length), cluster, u32(0), masterSeed, u64(0n));
assert.equal(linkSecret.toString("hex"), "da191fbd7ae2abdda9e6ffb8018b1846f90f9e4b9f7280702d3d1ccce868e15f");

console.log(`[raw-zero-sdk] OK: ${anchorIdl.instructions.length} instructions in both IDLs, encoding, account reading and seed recovery without the SDK`);
