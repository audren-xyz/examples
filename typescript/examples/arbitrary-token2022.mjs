import fs from "node:fs";
import path from "node:path";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import {
  AudrenWallet,
  CommitmentTree,
  DEFAULT_PROGRAM_ID,
  IndexedNullifierTree,
  SW_MODE,
  TOKEN_2022_PROGRAM_ID,
  associatedTokenAddress,
  buildCreateAtaIdempotentIx,
  computeToken2022TransferFee,
  decodeDepositMemo,
  deriveAddressWithSeed,
  deriveAssetIdKb,
  digestToBytes,
  encodeDepositMemo,
  formatTokenAmount,
  generateEd25519Signer,
  parseMintAccountData,
  parseTokenAmount,
  prepareOneWayEscrowPayout,
  randomDummyInput,
  ticketPda,
  zeroDigestAt,
} from "@audren-xyz/sdk";
import { AudrenWasmProver } from "@audren-xyz/sdk/prover";

// 1. Parse arbitrary Token-2022 mint TLV (TransferFeeConfig = 500 bps / 5% & PermanentDelegate guard)
function buildSyntheticToken2022Mint({ decimals = 6, feeBps = 500, maxFee = 1_000_000_000n, permanentDelegate = false } = {}) {
  const exts = [];
  if (feeBps > 0) {
    // Extension type 1 = TransferFeeConfig (108 B body)
    const body = new Uint8Array(108);
    const dv = new DataView(body.buffer);
    dv.setBigUint64(72, 0n, true);
    dv.setBigUint64(80, maxFee, true);
    dv.setUint16(88, feeBps, true);
    dv.setBigUint64(90, 0n, true);
    dv.setBigUint64(98, maxFee, true);
    dv.setUint16(106, feeBps, true);
    exts.push({ type: 1, body });
  }
  if (permanentDelegate) {
    // Extension type 12 = PermanentDelegate (32 B non-zero delegate pubkey)
    exts.push({ type: 12, body: new Uint8Array(32).fill(0x55) });
  }
  const tlvLen = exts.reduce((acc, e) => acc + 4 + e.body.length, 0);
  const raw = new Uint8Array(166 + tlvLen);
  raw[44] = decimals;
  raw[45] = 1; // isInitialized
  raw[165] = 1; // AccountType::Mint
  let off = 166;
  const dv = new DataView(raw.buffer);
  for (const e of exts) {
    dv.setUint16(off, e.type, true);
    dv.setUint16(off + 2, e.body.length, true);
    raw.set(e.body, off + 4);
    off += 4 + e.body.length;
  }
  return raw;
}

const mintSigner = { address: (await generateEd25519Signer()).signer.publicKey };
const blockedMintSigner = { address: (await generateEd25519Signer()).signer.publicKey };
const recipientSigner = { address: (await generateEd25519Signer()).signer.publicKey };
const operatorSigner = { address: (await generateEd25519Signer()).signer.publicKey };

const t22Parsed = parseMintAccountData(
  mintSigner.address,
  TOKEN_2022_PROGRAM_ID,
  buildSyntheticToken2022Mint({ decimals: 6, feeBps: 500 }),
  100,
);
assert.equal(t22Parsed.unsupportedReason, undefined);
assert.equal(t22Parsed.isCardSupported, false);
assert.equal(t22Parsed.decimals, 6);
assert.equal(t22Parsed.transferFeeBps, 500);

// 2. PermanentDelegate mints are cleanly flagged as unsupported upfront (error 7036 on-chain)
const blockedParsed = parseMintAccountData(
  blockedMintSigner.address,
  TOKEN_2022_PROGRAM_ID,
  buildSyntheticToken2022Mint({ decimals: 6, feeBps: 0, permanentDelegate: true }),
  100,
);
assert.ok(blockedParsed.unsupportedReason);
assert.equal(blockedParsed.hasPermanentDelegate, true);

// 3. Exact arbitrary-decimal parsing & formatting (0..18 decimals, u64 cap)
const gross = parseTokenAmount("0.400000", t22Parsed.decimals);
assert.equal(gross, 400_000n);
assert.equal(formatTokenAmount(gross, t22Parsed.decimals), "0.4");

// 4. Double-hop Token-2022 5% fee partial exit (`0x0A ExecViaEscrow` ZERO_OUTPUT) with private change
//    Note = 950,000 -> vault -> escrow (400,000 -> 380,000) -> recipient (380,000 -> 361,000 net!) + 550,000 private change!
const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x6b));
const assetId = deriveAssetIdKb(mintSigner.address);
const dep = encodeDepositMemo(alice.view.selfSs, new Uint8Array(8).fill(7), alice.view.spendPk, assetId, 950_000n);
const dec = decodeDepositMemo(
  alice.view.selfSs,
  alice.view.spendPk,
  digestToBytes(dep.commitment),
  dep.memo,
  [assetId],
  true,
);
assert.ok(dec && dec.amount === 950_000n);
const cmTree = new CommitmentTree();
cmTree.appendBundle(dep.commitment, zeroDigestAt(0), zeroDigestAt(0));
const imt = new IndexedNullifierTree();

const hop1Fee = computeToken2022TransferFee(gross, t22Parsed.transferFeeBps, t22Parsed.transferFeeMax);
assert.equal(hop1Fee, 20_000n);

const plan = prepareOneWayEscrowPayout({
  wallet: alice,
  cmTree,
  imt,
  inputs: [
    {
      eph: dec.eph,
      amount: 950_000n,
      blind4: dec.blind4,
      leafIdx: 0,
      merkleSiblings: cmTree.path(0),
      isDummy: false,
    },
    randomDummyInput(),
  ],
  mint: mintSigner.address,
  decimals: t22Parsed.decimals,
  tokenProgramId: TOKEN_2022_PROGRAM_ID,
  destinationAddress: recipientSigner.address,
  amount: gross,
  transferFeeBps: t22Parsed.transferFeeBps,
  transferFeeMax: t22Parsed.transferFeeMax,
  executor: operatorSigner.address,
  ticket: ticketPda(DEFAULT_PROGRAM_ID, operatorSigner.address, 1n).address,
  ticketOwner: operatorSigner.address,
  ledgerSeq: 0,
});
assert.equal(plan.routerTransferAmount, 380_000n);
assert.equal(plan.recipientNetAmount, 361_000n);
assert.equal(plan.privateChange, 550_000n);
assert.equal(plan.ensureAtas.length, 2); // escrow ATA + recipient ATA
assert.equal(plan.setupInstructions.length, 2);

// Generate and verify a real SmallWood+GKR WASM proof and build the 0x0A settlement instruction!
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const wasm = fs.readFileSync(path.resolve(__dirname, "../../../audren/packages/sdk/wasm/audren_prover.wasm"));
const prover = await AudrenWasmProver.fromBytes(wasm, true);
const proved = prover.prove(plan.proveParams);
assert.equal(prover.verify(proved.proofBytes, proved.pubInputsBytes, SW_MODE.SW128_DB), true);
const settleIx = plan.buildSettlementIx(proved);
assert.equal(settleIx.data[0], 0x0a);
assert.ok(settleIx.keys.length >= 24);

// 5. Zero-config deterministic proof buffer (`CreateAccountWithSeed`) & Token-2022 ATA derivation
const seededBuf = deriveAddressWithSeed(operatorSigner.address, "audren_buf_0", DEFAULT_PROGRAM_ID);
assert.ok(seededBuf.length >= 32);
const dstAta = associatedTokenAddress(recipientSigner.address, mintSigner.address, TOKEN_2022_PROGRAM_ID);
const ataIx = buildCreateAtaIdempotentIx({
  payer: operatorSigner.address,
  owner: recipientSigner.address,
  mint: mintSigner.address,
  tokenProgramId: TOKEN_2022_PROGRAM_ID,
}).instruction;
assert.equal(ataIx.keys[1].pubkey, dstAta.address);

console.log(
  `[arbitrary-token2022] OK — Token-2022 5% fee double-hop (${gross} -> ${plan.routerTransferAmount} -> ${plan.recipientNetAmount} net, ${plan.privateChange} private change), auto-ATAs=${plan.ensureAtas.length}, PermanentDelegate blocked, seeded buffer=${seededBuf.slice(0, 12)}…`,
);
