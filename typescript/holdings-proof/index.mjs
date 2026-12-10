/**
 * Audren Example — Mode 3 Live Zero-Knowledge Proof of Holdings & Threshold Proofs
 * (`audren-balance-proof/v2`, BLS12-381 Groth16).
 *
 * Hash-based note ownership, hybrid post-quantum confidentiality for
 * supported recipient memos, and classical BLS12-381 spend soundness.
 *
 * Demonstrates ALL THREE privacy-preserving holdings primitives:
 *   1. Token Ownership (`minThreshold = 1n`): prove "I currently hold shielded SOL"
 *      without revealing your balance (22 SOL total stays hidden).
 *   2. Multi-Note Threshold Holdings (`>= 20 SOL` across 4 fragmented notes = 8 + 7 + 4 + 3 = 22 SOL):
 *      proves live unspent solvency across 2 disjoint BLS12-381 Groth16 sub-proofs with ZERO
 *      on-chain consolidation, produces the compact `X-Audren-Holdings-Proof` HTTP header, and
 *      verifies it using pure-JS `@noble/curves/bls12-381` (ZERO WASM on the verifier side!) plus
 *      `GlobalRootHistory` + 0-byte `NullifierPDA` unspentness checks (including spent-note rejection).
 *   3. Multi-Asset Portfolio Proof (`>= 20 SOL` + `>= 10,000 USDC` under ONE challenge).
 *
 * Privacy boundary: Mode 3 live unspentness verification discloses the backing note nullifier(s)
 * (`nf0`, and `nf1` when non-zero) to the verifier so they can confirm those notes are currently
 * unspent on-chain; the verifier can later observe when those exact notes are spent unless you
 * rotate them via a private self-transfer after proving.
 *
 * Optional live RPC verification mode:
 *   SOLANA_RPC_URL="https://your-solana-rpc" \
 *   AUDREN_HOLDINGS_HEADER="<compact base64url header>" \
 *   AUDREN_MINT="So11111111111111111111111111111111111111112" \
 *   AUDREN_VERIFIER_DOMAIN="audren.xyz" \
 *   AUDREN_CHALLENGE_HEX="<64-char hex>" \
 *   AUDREN_MIN_THRESHOLD="1000000" \
 *   pnpm holdings-proof
 */

import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import {
  AUDREN_PROGRAM_ID,
  AudrenBalanceProofError,
  BALANCE_PROOF_HTTP_HEADER,
  BUNDLE_KIND_DEPOSIT,
  CompactWalletStore,
  DEFAULT_ROOT_EPOCH_INTERVAL,
  PROTOCOL_VERSION,
  ROOTS_MAGIC,
  ROOT_HISTORY_LEN,
  RT_OFF_BUMP,
  RT_OFF_EPOCH_COUNT,
  RT_OFF_EPOCH_CURSOR,
  RT_OFF_EPOCH_INTERVAL,
  RT_OFF_EPOCH_RING,
  RT_OFF_LATEST_SHA256_ROOT,
  RT_OFF_LATEST_SLOT,
  RT_OFF_MAGIC,
  RT_OFF_POOL_ID,
  RT_OFF_SLOT_COUNT,
  RT_OFF_SLOT_CURSOR,
  RT_OFF_SLOT_RING,
  RT_OFF_STABLE_EPOCH_ID,
  RT_OFF_STABLE_SLOT,
  RT_OFF_VERSION,
  RT_OFF_VK_ID,
  RedundantForest,
  TREE_MAGIC,
  TREE_STATE_LEN,
  TR_OFF_BUMP,
  TR_OFF_DIGITS,
  TR_OFF_LIVE_PEAKS,
  TR_OFF_MAGIC,
  TR_OFF_NEXT_BUNDLE,
  TR_OFF_NEXT_MEMO,
  TR_OFF_POOL_ID,
  TR_OFF_RENT_BUMP,
  TR_OFF_STABLE_BUNDLE_INDEX,
  TR_OFF_STABLE_DIGITS,
  TR_OFF_STABLE_EPOCH_ID,
  TR_OFF_STABLE_PEAKS,
  TR_OFF_VERSION,
  VK_ID_DEFAULT,
  WSOL_MINT,
  base58Decode,
  computeAGlobalCompressed,
  computeDepositBundle,
  computeDepositUserPre,
  computeNoteCommitment,
  computeRealNullifier,
  decodeBalanceProofHeader,
  decodeGlobalRootHistory,
  deriveAssetId,
  deriveBalanceProofRpcAccounts,
  deriveKeysFromSeed,
  deriveStealthOwner,
  encodeBalanceProofHeader,
  frToBeBytes,
  verifyBalanceProofOnChainState,
  verifyThresholdBalanceProofCrypto,
  verifyThresholdBalanceProofEndToEnd,
} from '@audren-xyz/sdk';
import { AudrenWasmProver } from '@audren-xyz/sdk/prover';

const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';

function buildMockTreeAndRoots(leavesFr, latestSlot = 500_000n) {
  const forest = new RedundantForest();
  for (const lf of leavesFr) forest.append(lf);
  const aGlobal = computeAGlobalCompressed(forest.peaks);
  const sha256Root = new Uint8Array(32).fill(0xbb);
  const n = BigInt(leavesFr.length);
  const epochId = latestSlot / DEFAULT_ROOT_EPOCH_INTERVAL;

  const treeBuf = new Uint8Array(TREE_STATE_LEN);
  const tdv = new DataView(treeBuf.buffer);
  treeBuf.set(new TextEncoder().encode(TREE_MAGIC), TR_OFF_MAGIC);
  treeBuf[TR_OFF_VERSION] = PROTOCOL_VERSION;
  treeBuf[TR_OFF_BUMP] = 255;
  treeBuf[TR_OFF_RENT_BUMP] = 254;
  tdv.setUint32(TR_OFF_POOL_ID, 0, true);
  tdv.setBigUint64(TR_OFF_NEXT_BUNDLE, n, true);
  tdv.setBigUint64(TR_OFF_NEXT_MEMO, n, true);
  tdv.setBigUint64(TR_OFF_STABLE_EPOCH_ID, epochId, true);
  tdv.setBigUint64(TR_OFF_STABLE_BUNDLE_INDEX, n, true);
  treeBuf.set(forest.digits, TR_OFF_DIGITS);
  treeBuf.set(forest.digits, TR_OFF_STABLE_DIGITS);
  for (let i = 0; i < forest.peaks.length; i++) {
    const pb = frToBeBytes(forest.peaks[i]);
    treeBuf.set(pb, TR_OFF_LIVE_PEAKS + i * 32);
    treeBuf.set(pb, TR_OFF_STABLE_PEAKS + i * 32);
  }

  const rhBuf = new Uint8Array(ROOT_HISTORY_LEN);
  const rdv = new DataView(rhBuf.buffer);
  rhBuf.set(new TextEncoder().encode(ROOTS_MAGIC), RT_OFF_MAGIC);
  rhBuf[RT_OFF_VERSION] = PROTOCOL_VERSION;
  rhBuf[RT_OFF_BUMP] = 254;
  rhBuf[RT_OFF_VK_ID] = VK_ID_DEFAULT;
  rdv.setUint32(RT_OFF_POOL_ID, 0, true);
  rdv.setUint16(RT_OFF_SLOT_CURSOR, 0, true);
  rdv.setUint16(RT_OFF_EPOCH_CURSOR, 0, true);
  rdv.setUint16(RT_OFF_SLOT_COUNT, 1, true);
  rdv.setUint16(RT_OFF_EPOCH_COUNT, 1, true);
  rdv.setBigUint64(RT_OFF_LATEST_SLOT, latestSlot, true);
  rdv.setBigUint64(RT_OFF_STABLE_EPOCH_ID, epochId, true);
  rdv.setBigUint64(RT_OFF_STABLE_SLOT, latestSlot, true);
  rdv.setBigUint64(RT_OFF_EPOCH_INTERVAL, DEFAULT_ROOT_EPOCH_INTERVAL, true);
  rhBuf.set(sha256Root, RT_OFF_LATEST_SHA256_ROOT);
  rhBuf.set(aGlobal, RT_OFF_SLOT_RING);
  rdv.setBigUint64(RT_OFF_SLOT_RING + 48, latestSlot, true);
  rhBuf.set(aGlobal, RT_OFF_EPOCH_RING);
  rhBuf.set(sha256Root, RT_OFF_EPOCH_RING + 48);
  rdv.setBigUint64(RT_OFF_EPOCH_RING + 80, latestSlot, true);
  rdv.setBigUint64(RT_OFF_EPOCH_RING + 88, 0n, true);
  const decodedRoots = decodeGlobalRootHistory(rhBuf);
  assert.equal(decodedRoots.epochRing[0].slot, latestSlot);
  return { treeRaw: treeBuf, rootsRaw: rhBuf };
}

async function main() {
  // Optional live Solana RPC verification mode for an existing X-Audren-Holdings-Proof header
  const liveHeader = process.env.AUDREN_HOLDINGS_HEADER?.trim();
  const liveRpcUrl = (process.env.SOLANA_RPC_URL ?? process.env.AUDREN_RPC_URL)?.trim();
  if ((liveHeader && !liveRpcUrl) || (!liveHeader && liveRpcUrl)) {
    throw new Error(
      'Live RPC verification mode requires BOTH AUDREN_HOLDINGS_HEADER and SOLANA_RPC_URL (or AUDREN_RPC_URL) plus AUDREN_VERIFIER_DOMAIN and AUDREN_CHALLENGE_HEX. Unset both to run the offline mock fixture.',
    );
  }
  if (liveHeader && liveRpcUrl) {
    const mint = process.env.AUDREN_MINT?.trim() || WSOL_MINT;
    const minThreshold = BigInt(process.env.AUDREN_MIN_THRESHOLD?.trim() || '1');
    const verifierDomain = process.env.AUDREN_VERIFIER_DOMAIN?.trim();
    if (!verifierDomain) {
      throw new Error(
        'AUDREN_VERIFIER_DOMAIN is required when verifying a live AUDREN_HOLDINGS_HEADER (set it to the exact verifier hostname that issued AUDREN_CHALLENGE_HEX)',
      );
    }
    const challengeHex = process.env.AUDREN_CHALLENGE_HEX?.trim();
    if (!challengeHex || !/^[0-9a-fA-F]{64}$/.test(challengeHex)) {
      throw new Error(
        'AUDREN_CHALLENGE_HEX must be a valid 64-character hex string when verifying a live AUDREN_HOLDINGS_HEADER',
      );
    }
    const proof = decodeBalanceProofHeader(liveHeader);
    const verified = await verifyThresholdBalanceProofEndToEnd({
      rpcUrl: liveRpcUrl,
      proof,
      expect: {
        programId: AUDREN_PROGRAM_ID,
        poolId: 0,
        expectedVkId: VK_ID_DEFAULT,
        mint,
        minThreshold,
        verifierDomain,
        challenge: challengeHex,
        requireExpiry: true,
      },
    });
    console.log(
      `[LIVE RPC VERIFIED] proven >= ${verified.summary.provenThreshold} units of ${verified.summary.mint} (${verified.summary.subProofCount} sub-proofs, ${verified.summary.uniqueNullifiers.length} unspent nullifiers)`,
    );
    return;
  }

  console.log('=== Audren Mode 3: BLS12-381 ZK Proof of Holdings & Threshold Proofs (Offline Mock Fixture) ===');

  // OFFLINE DEMO SEED ONLY: production wallets MUST use crypto.getRandomValues(new Uint8Array(32)).
  const seed = new Uint8Array(32).fill(0x55);
  const keys = deriveKeysFromSeed(seed);
  const wsolBytes = base58Decode(WSOL_MINT);
  const wsolAssetId = deriveAssetId(wsolBytes);
  const usdcBytes = base58Decode(USDC_MINT);
  const usdcAssetId = deriveAssetId(usdcBytes);

  // Synced CompactWalletStore holding 4 fragmented SOL notes (8 + 7 + 4 + 3 = 22 SOL)
  // plus 1 USDC note (12,500 USDC) in the unified H=26 Multi-Asset Shielded Pool.
  const store = new CompactWalletStore(0, 0n);
  const noteSpecs = [
    { mintBytes: wsolBytes, assetId: wsolAssetId, amount: 8_000_000_000n },
    { mintBytes: wsolBytes, assetId: wsolAssetId, amount: 7_000_000_000n },
    { mintBytes: wsolBytes, assetId: wsolAssetId, amount: 4_000_000_000n },
    { mintBytes: wsolBytes, assetId: wsolAssetId, amount: 3_000_000_000n },
    { mintBytes: usdcBytes, assetId: usdcAssetId, amount: 12_500_000_000n },
  ];
  const leavesFr = [];
  for (let idx = 0; idx < noteSpecs.length; idx++) {
    const { mintBytes, assetId, amount } = noteSpecs[idx];
    const tweakFr = BigInt(100 + idx);
    const blindingFr = BigInt(900 + idx);
    const stealthFr = deriveStealthOwner(keys.spendPk, tweakFr);
    const cmFr = computeNoteCommitment(stealthFr, assetId, amount, blindingFr);
    const upFr = computeDepositUserPre(stealthFr, blindingFr);
    const blFr = computeDepositBundle(upFr, assetId, amount, BigInt(idx));
    const nfFr = computeRealNullifier(keys.nk, blFr, 0);
    const leafBe = frToBeBytes(blFr);
    leavesFr.push(blFr);
    store.frontierBundles.push(leafBe);
    store.notes.push({
      poolId: 0,
      bundleIndex: BigInt(idx),
      slotInBundle: 0,
      bundleKind: BUNDLE_KIND_DEPOSIT,
      memoIndex: BigInt(idx),
      mint: mintBytes,
      amount,
      tweak: frToBeBytes(tweakFr),
      blinding: frToBeBytes(blindingFr),
      stealthOwner: frToBeBytes(stealthFr),
      commitment: frToBeBytes(cmFr),
      bundleLeaf: leafBe,
      nullifier: frToBeBytes(nfFr),
      sibA: new Uint8Array(32),
      sibB: new Uint8Array(32),
      sibC: new Uint8Array(32),
      producerNf0: new Uint8Array(32),
      execOtherOutAmount: 0n,
      execOtherRfdAmount: 0n,
      paymentId: new Uint8Array(14),
      isDynamic: false,
      isRefund: false,
      spent: false,
      authenticated: true,
      frozenIntraSiblings: null,
    });
  }
  store.nextMemoIndex = BigInt(noteSpecs.length);

  const { treeRaw, rootsRaw } = buildMockTreeAndRoots(leavesFr, 500_000n);
  const rootHistory = decodeGlobalRootHistory(rootsRaw);
  const expiresAtUnix = Math.floor(Date.now() / 1000) + 900;

  const prover = await AudrenWasmProver.init();
  try {
    const verifierDomain = 'dex.example';

    // Case A: Token Ownership ("I hold SOL, exact balance hidden")
    const challengeA = new Uint8Array(randomBytes(32));
    const proofA = prover.proveThresholdBalanceFromStore({
      keys,
      store,
      treeRaw,
      rootHistory,
      mint: WSOL_MINT,
      minThreshold: 1n,
      verifierDomain,
      challenge: challengeA,
      expiresAtUnix,
    });
    const headerA = encodeBalanceProofHeader(proofA);
    const summaryA = verifyThresholdBalanceProofCrypto(decodeBalanceProofHeader(headerA), {
      programId: AUDREN_PROGRAM_ID,
      poolId: 0,
      expectedVkId: VK_ID_DEFAULT,
      mint: WSOL_MINT,
      minThreshold: 1n,
      verifierDomain,
      challenge: challengeA,
      requireExpiry: true,
    });
    const verifiedA = verifyBalanceProofOnChainState({
      summary: summaryA,
      rootsRaw,
      checkpointsRaw: [],
      nullifiersOwnedByProgram: summaryA.uniqueNullifiers.map(() => false),
      verifiedAtSlot: 500_000n,
    });
    console.log(
      `[1/3 TOKEN OWNERSHIP · MOCK] Verified unspent WSOL ownership (>= ${verifiedA.summary.provenThreshold} lamport; 22 SOL total hidden, ${verifiedA.summary.uniqueNullifiers.length} nullifiers)`,
    );

    // Case B: Multi-Note Threshold Holdings (prove >= 20 SOL across 4 notes in 2 BLS12-381 sub-proofs)
    const thresholdLamports = 20_000_000_000n;
    const challengeB = new Uint8Array(randomBytes(32));
    const proofB = prover.proveThresholdBalanceFromStore({
      keys,
      store,
      treeRaw,
      rootHistory,
      mint: WSOL_MINT,
      minThreshold: thresholdLamports,
      verifierDomain,
      challenge: challengeB,
      expiresAtUnix,
    });
    const headerB = encodeBalanceProofHeader(proofB);
    const summaryB = verifyThresholdBalanceProofCrypto(decodeBalanceProofHeader(headerB), {
      programId: AUDREN_PROGRAM_ID,
      poolId: 0,
      expectedVkId: VK_ID_DEFAULT,
      mint: WSOL_MINT,
      minThreshold: thresholdLamports,
      verifierDomain,
      challenge: challengeB,
      requireExpiry: true,
    });
    const verifiedB = verifyBalanceProofOnChainState({
      summary: summaryB,
      rootsRaw,
      checkpointsRaw: [],
      nullifiersOwnedByProgram: summaryB.uniqueNullifiers.map(() => false),
      verifiedAtSlot: 500_000n,
    });
    console.log(
      `[2/3 THRESHOLD · MOCK]       Verified unspent >= ${Number(verifiedB.summary.provenThreshold) / 1e9} SOL across ${verifiedB.summary.subProofCount} sub-proofs (${verifiedB.summary.uniqueNullifiers.length} nullifiers; 22 SOL exact total hidden; ${BALANCE_PROOF_HTTP_HEADER} = ${headerB.length} B)`,
    );

    // Case C: Multi-Asset Portfolio Proof (>= 20 SOL + >= 10,000 USDC under ONE shared challenge)
    const challengeC = new Uint8Array(randomBytes(32));
    const solPortfolioProof = prover.proveThresholdBalanceFromStore({
      keys,
      store,
      treeRaw,
      rootHistory,
      mint: WSOL_MINT,
      minThreshold: thresholdLamports,
      verifierDomain,
      challenge: challengeC,
      expiresAtUnix,
    });
    const solPortfolioSummary = verifyThresholdBalanceProofCrypto(solPortfolioProof, {
      programId: AUDREN_PROGRAM_ID,
      poolId: 0,
      expectedVkId: VK_ID_DEFAULT,
      mint: WSOL_MINT,
      minThreshold: thresholdLamports,
      verifierDomain,
      challenge: challengeC,
      requireExpiry: true,
    });
    const solPortfolioRpc = deriveBalanceProofRpcAccounts(solPortfolioSummary);
    const solPortfolioVerified = verifyBalanceProofOnChainState({
      summary: solPortfolioSummary,
      rootsRaw,
      checkpointsRaw: [],
      nullifiersOwnedByProgram: solPortfolioRpc.nullifierPdas.map(() => false),
      verifiedAtSlot: 500_000n,
    });
    const usdcProof = prover.proveThresholdBalanceFromStore({
      keys,
      store,
      treeRaw,
      rootHistory,
      mint: USDC_MINT,
      minThreshold: 10_000_000_000n,
      verifierDomain,
      challenge: challengeC,
      expiresAtUnix,
    });
    const usdcSummary = verifyThresholdBalanceProofCrypto(usdcProof, {
      programId: AUDREN_PROGRAM_ID,
      poolId: 0,
      expectedVkId: VK_ID_DEFAULT,
      mint: USDC_MINT,
      minThreshold: 10_000_000_000n,
      verifierDomain,
      challenge: challengeC,
      requireExpiry: true,
    });
    const usdcRpc = deriveBalanceProofRpcAccounts(usdcSummary);
    const usdcVerified = verifyBalanceProofOnChainState({
      summary: usdcSummary,
      rootsRaw,
      checkpointsRaw: [],
      nullifiersOwnedByProgram: usdcRpc.nullifierPdas.map(() => false),
      verifiedAtSlot: 500_000n,
    });
    console.log(
      `[3/3 PORTFOLIO · MOCK]       Verified 2 assets under ONE challenge (>= ${Number(solPortfolioVerified.summary.provenThreshold) / 1e9} SOL + >= ${Number(usdcVerified.summary.provenThreshold) / 1e6} USDC; exact 22 SOL & 12,500 USDC hidden, ${solPortfolioVerified.summary.uniqueNullifiers.length + usdcVerified.summary.uniqueNullifiers.length} nullifiers)`,
    );

    // Negative check: spent 0-byte program-owned NullifierPDA fails closed with NOTE_SPENT
    assert.throws(
      () =>
        verifyBalanceProofOnChainState({
          summary: summaryB,
          rootsRaw,
          checkpointsRaw: [],
          nullifiersOwnedByProgram: summaryB.uniqueNullifiers.map((_, i) => i === 0),
          verifiedAtSlot: 500_000n,
        }),
      (err) => err instanceof AudrenBalanceProofError && err.code === 'NOTE_SPENT',
    );
    console.log('[NEGATIVE CHECK]   Spent 0-byte NullifierPDA -> REJECTED (NOTE_SPENT)');
  } finally {
    prover.dispose();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
