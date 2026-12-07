/**
 * Audren v1 Example — Mode 3 Live Zero-Knowledge Proof of Holdings & Threshold Proofs
 * (`audren-balance-proof/v1`).
 *
 * Demonstrates ALL THREE privacy-preserving holdings primitives with minimal ceremony using
 * 1-call `proveHoldings()`, `provePortfolioHoldings()`, `verifyHoldings()`, and
 * `verifyPortfolioHoldings()`:
 *   1. Token Ownership (`minThreshold = 1n` default): prove "I currently hold shielded SOL"
 *      without revealing your balance (8 SOL note / 22 SOL total stays hidden).
 *   2. Multi-Note Threshold Holdings (`>= 20 SOL` across 4 fragmented notes = 8 + 7 + 4 + 3 = 22 SOL):
 *      proves live unspent solvency across 2 disjoint Groth16 sub-proofs with ZERO on-chain
 *      consolidation, produces the compact `X-Audren-Holdings-Proof` HTTP header, and verifies it
 *      using pure-JS `@noble/curves/bn254` (ZERO WASM on the verifier side!) plus live
 *      `GlobalRootHistory` + 0-byte `NullifierPDA` unspentness checks (including SystemProgram
 *      1-lamport dust-griefing defense and spent-note rejection).
 *   3. Multi-Asset Portfolio Proof (`>= 20 SOL` + `>= 10,000 USDC` under ONE challenge):
 *      proves live unspent solvency across multiple assets in one call and verifies the entire
 *      portfolio in ONE batched Solana RPC call.
 *
 * Optional live RPC verification mode:
 *   SOLANA_RPC_URL="https://your-solana-rpc" \
 *   AUDREN_HOLDINGS_HEADER="<compact base64url header>" \
 *   AUDREN_MINT="So11111111111111111111111111111111111111112" \
 *   AUDREN_VERIFIER_DOMAIN="audren.xyz" \
 *   AUDREN_CHALLENGE_HEX="<64-char hex>" \
 *   AUDREN_MIN_THRESHOLD="1000000" \
 *   pnpm holdings-proof
 *
 * Privacy boundary:
 *   Live unspentness verification checks each backing note's 0-byte `NullifierPDA` on Solana,
 *   sharing those nullifier(s) with the verifier (who can recognize when that specific note is
 *   later spent on-chain, or correlate two colluding verifiers given proofs for the same unspent
 *   note). Rotating the note via a private `Transact` self-transfer isolates future spends.
 */

import assert from 'node:assert/strict';
import {
  AUDREN_PROGRAM_ID,
  AudrenBalanceProofError,
  BALANCE_PROOF_HTTP_HEADER,
  CompactWalletStore,
  DEFAULT_ROOT_EPOCH_INTERVAL,
  NUM_LANES,
  PROTOCOL_VERSION,
  ROOTS_MAGIC,
  ROOT_HISTORY_LEN,
  RT_OFF_BUMP,
  RT_OFF_EPOCH_COUNT,
  RT_OFF_EPOCH_CURSOR,
  RT_OFF_EPOCH_INTERVAL,
  RT_OFF_EPOCH_RING,
  RT_OFF_LATEST_LANE_COUNTS,
  RT_OFF_LATEST_LANE_ROOTS,
  RT_OFF_LATEST_SLOT,
  RT_OFF_LATEST_SUPER_ROOT,
  RT_OFF_MAGIC,
  RT_OFF_POOL_ID,
  RT_OFF_SLOT_COUNT,
  RT_OFF_SLOT_CURSOR,
  RT_OFF_SLOT_RING,
  RT_OFF_STABLE_EPOCH_ID,
  RT_OFF_STABLE_LANE_COUNTS,
  RT_OFF_STABLE_LANE_ROOTS,
  RT_OFF_STABLE_SLOT,
  RT_OFF_STABLE_SUPER_ROOT,
  RT_OFF_VERSION,
  SYSTEM_PROGRAM_ID,
  WSOL_MINT,
  ZERO_HASHES_4ARY,
  base58Decode,
  computeNoteCommitment,
  computeRealNullifier,
  computeSubtree256Root,
  computeSuperRoot4Ary,
  decodeGlobalRootHistory,
  deriveAssetId,
  deriveKeysFromSeed,
  deriveStealthOwner,
  frToBeBytes,
  generateBalanceProofChallenge,
  poseidon4,
  verifyHoldings,
  verifyPortfolioHoldings,
} from '@audren-xyz/sdk';
import { AudrenWasmProver, proveHoldings, provePortfolioHoldings } from '@audren-xyz/sdk/prover';

const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';

function buildMockGlobalRootHistory(lane0LeavesFr, latestSlot = 500_000n) {
  let lane0Root = computeSubtree256Root(lane0LeavesFr, lane0LeavesFr.length);
  for (let lvl = 4; lvl < 18; lvl++) {
    lane0Root = poseidon4(
      lane0Root,
      ZERO_HASHES_4ARY[lvl],
      ZERO_HASHES_4ARY[lvl],
      ZERO_HASHES_4ARY[lvl],
    );
  }
  const laneRootsFr = Array.from({ length: NUM_LANES }, (_, l) =>
    l === 0 ? lane0Root : ZERO_HASHES_4ARY[18],
  );
  const superRootBytes = frToBeBytes(computeSuperRoot4Ary(laneRootsFr));
  const buf = new Uint8Array(ROOT_HISTORY_LEN);
  const dv = new DataView(buf.buffer);
  buf.set(new TextEncoder().encode(ROOTS_MAGIC), RT_OFF_MAGIC);
  buf[RT_OFF_VERSION] = PROTOCOL_VERSION;
  buf[RT_OFF_BUMP] = 254;
  dv.setUint16(RT_OFF_SLOT_CURSOR, 0, true);
  dv.setUint32(RT_OFF_POOL_ID, 0, true);
  dv.setUint16(RT_OFF_EPOCH_CURSOR, 0, true);
  dv.setUint16(RT_OFF_SLOT_COUNT, 1, true);
  dv.setUint16(RT_OFF_EPOCH_COUNT, 1, true);
  dv.setBigUint64(RT_OFF_LATEST_SLOT, latestSlot, true);
  dv.setBigUint64(RT_OFF_STABLE_SLOT, latestSlot, true);
  dv.setBigUint64(RT_OFF_STABLE_EPOCH_ID, latestSlot / DEFAULT_ROOT_EPOCH_INTERVAL, true);
  dv.setBigUint64(RT_OFF_EPOCH_INTERVAL, DEFAULT_ROOT_EPOCH_INTERVAL, true);
  buf.set(superRootBytes, RT_OFF_LATEST_SUPER_ROOT);
  buf.set(superRootBytes, RT_OFF_STABLE_SUPER_ROOT);
  for (let l = 0; l < NUM_LANES; l++) {
    const lr = frToBeBytes(laneRootsFr[l]);
    const cnt = l === 0 ? BigInt(lane0LeavesFr.length) : 0n;
    buf.set(lr, RT_OFF_LATEST_LANE_ROOTS + l * 32);
    buf.set(lr, RT_OFF_STABLE_LANE_ROOTS + l * 32);
    dv.setBigUint64(RT_OFF_LATEST_LANE_COUNTS + l * 8, cnt, true);
    dv.setBigUint64(RT_OFF_STABLE_LANE_COUNTS + l * 8, cnt, true);
  }
  buf.set(superRootBytes, RT_OFF_SLOT_RING);
  dv.setBigUint64(RT_OFF_SLOT_RING + 32, latestSlot, true);
  buf.set(superRootBytes, RT_OFF_EPOCH_RING);
  dv.setBigUint64(RT_OFF_EPOCH_RING + 32, latestSlot, true);
  return buf;
}

async function main() {
  // Optional live Solana RPC verification mode for an existing X-Audren-Holdings-Proof header
  const liveHeader = process.env.AUDREN_HOLDINGS_HEADER?.trim();
  const liveRpcUrl = (process.env.SOLANA_RPC_URL ?? process.env.AUDREN_RPC_URL)?.trim();
  if ((liveHeader && !liveRpcUrl) || (!liveHeader && liveRpcUrl)) {
    throw new Error(
      'Live RPC verification mode requires BOTH AUDREN_HOLDINGS_HEADER and SOLANA_RPC_URL (or AUDREN_RPC_URL) plus AUDREN_CHALLENGE_HEX. Unset both to run the offline mock fixture.',
    );
  }
  if (liveHeader && liveRpcUrl) {
    const mint = process.env.AUDREN_MINT?.trim() || WSOL_MINT;
    const minThreshold = BigInt(process.env.AUDREN_MIN_THRESHOLD?.trim() || '1');
    const verifierDomain = process.env.AUDREN_VERIFIER_DOMAIN?.trim() || 'audren.xyz';
    const challenge = process.env.AUDREN_CHALLENGE_HEX?.trim();
    if (!challenge) {
      throw new Error('AUDREN_CHALLENGE_HEX is required when verifying a live AUDREN_HOLDINGS_HEADER');
    }
    const verified = await verifyHoldings(
      liveHeader,
      {
        mint,
        minThreshold,
        verifierDomain,
        challenge,
        requireExpiry: true,
      },
      { rpcUrl: liveRpcUrl },
    );
    console.log(
      `[LIVE RPC VERIFIED] proven >= ${verified.provenThreshold} units of ${verified.mint} (${verified.subProofCount} sub-proofs, ${verified.uniqueNullifiers.length} unspent nullifiers)`,
    );
    return;
  }

  console.log('=== Audren v1 Mode 3: ZK Proof of Holdings & Threshold Proofs (Offline Mock Fixture) ===');

  // OFFLINE DEMO SEED ONLY: production wallets MUST use crypto.getRandomValues(new Uint8Array(32)).
  const seed = new Uint8Array(32).fill(0x55);
  const keys = deriveKeysFromSeed(seed);
  const wsolBytes = base58Decode(WSOL_MINT);
  const assetId = deriveAssetId(wsolBytes);

  // Synced CompactWalletStore holding 4 fragmented SOL notes (8 + 7 + 4 + 3 = 22 SOL)
  // plus 1 USDC note (12,500 USDC) in the same global Multi-Asset Shielded Pool.
  const usdcBytes = base58Decode(USDC_MINT);
  const usdcAssetId = deriveAssetId(usdcBytes);
  const store = new CompactWalletStore(0, 0n);
  const noteSpecs = [
    { mintBytes: wsolBytes, assetId, amount: 8_000_000_000n },
    { mintBytes: wsolBytes, assetId, amount: 7_000_000_000n },
    { mintBytes: wsolBytes, assetId, amount: 4_000_000_000n },
    { mintBytes: wsolBytes, assetId, amount: 3_000_000_000n },
    { mintBytes: usdcBytes, assetId: usdcAssetId, amount: 12_500_000_000n },
  ];
  const leavesFr = [];
  for (let idx = 0; idx < noteSpecs.length; idx++) {
    const { mintBytes, assetId: noteAssetId, amount } = noteSpecs[idx];
    const tweakFr = BigInt(100 + idx);
    const blindingFr = BigInt(900 + idx);
    const stealthOwnerFr = deriveStealthOwner(keys.spendPk, tweakFr);
    const cmFr = computeNoteCommitment(stealthOwnerFr, noteAssetId, amount, blindingFr);
    const nfFr = computeRealNullifier(keys.nk, cmFr, BigInt(idx));
    const cmBe = frToBeBytes(cmFr);
    leavesFr.push(cmFr);
    store.lanes[0].frontierLeaves.push(cmBe);
    store.notes.push({
      poolId: 0,
      laneId: 0,
      leafIndex: BigInt(idx),
      globalLeafIndex: BigInt(idx),
      mint: mintBytes,
      amount,
      tweak: frToBeBytes(tweakFr),
      blinding: frToBeBytes(blindingFr),
      stealthOwner: frToBeBytes(stealthOwnerFr),
      commitment: cmBe,
      nullifier: frToBeBytes(nfFr),
      paymentId: new Uint8Array(14),
      isDynamic: false,
      spent: false,
      frozenIntraSiblings: null,
      frozenIntraPositions: null,
    });
  }
  store.lanes[0].nextMemoLeaf = BigInt(noteSpecs.length);

  const rootHistoryBytes = buildMockGlobalRootHistory(leavesFr, 500_000n);
  const rootHistory = decodeGlobalRootHistory(rootHistoryBytes);

  const prover = await AudrenWasmProver.init();
  try {
    const verifierDomain = 'dex.example';

    // -------------------------------------------------------------------------
    // Case A: Token Ownership ("I hold SOL, exact balance hidden")
    // -------------------------------------------------------------------------
    const challengeA = generateBalanceProofChallenge();
    const { header: headerA } = await proveHoldings(prover, {
      keys,
      store,
      rootHistory,
      mint: WSOL_MINT,
      // minThreshold omitted -> defaults to 1n (token ownership, exact balance hidden)
      verifierDomain,
      challenge: challengeA,
      ttlSec: 900,
    });

    // Verify with pure-JS @noble/curves/bn254 (ZERO WASM!) using owner-aware RPC entries:
    // 1-lamport SystemProgram dust on an unspent NullifierPDA is automatically ignored by owner!
    const verifiedA = await verifyHoldings(
      headerA,
      {
        mint: WSOL_MINT,
        verifierDomain,
        challenge: challengeA,
        requireExpiry: true,
      },
      {
        fetchMultipleAccountsWithOwner: async (addrs) => [
          { owner: AUDREN_PROGRAM_ID, data: rootHistoryBytes },
          null, // RootCheckpoint PDA (unarchived; verified against live GlobalRootHistory)
          { owner: SYSTEM_PROGRAM_ID, data: new Uint8Array(0) }, // 1-lamport dust griefing on nf0 -> unspent!
          ...addrs.slice(3).map(() => null),
        ],
      },
    );
    console.log(
      `[1/3 TOKEN OWNERSHIP · MOCK] Verified unspent WSOL ownership against mock GlobalRootHistory (>= ${verifiedA.provenThreshold} lamport; 22 SOL total hidden, dust griefing defeated, ${verifiedA.uniqueNullifiers.length} padded nullifiers)`,
    );

    // -------------------------------------------------------------------------
    // Case B: Multi-Note Threshold Holdings (prove >= 20 SOL across 4 notes)
    // -------------------------------------------------------------------------
    const thresholdLamports = 20_000_000_000n; // 20 SOL
    const challengeB = generateBalanceProofChallenge();
    const { header: headerB } = await proveHoldings(prover, {
      keys,
      store,
      rootHistory,
      mint: WSOL_MINT,
      minThreshold: thresholdLamports,
      verifierDomain,
      challenge: challengeB,
      ttlSec: 900,
    });

    const verifiedB = await verifyHoldings(
      headerB,
      {
        mint: WSOL_MINT,
        minThreshold: thresholdLamports,
        verifierDomain,
        challenge: challengeB,
        requireExpiry: true,
      },
      {
        fetchMultipleAccountsWithOwner: async (addrs) => [
          { owner: AUDREN_PROGRAM_ID, data: rootHistoryBytes },
          ...addrs.slice(1).map(() => null),
        ],
      },
    );
    console.log(
      `[2/3 THRESHOLD · MOCK]       Verified unspent >= ${Number(verifiedB.provenThreshold) / 1e9} SOL across ${verifiedB.subProofCount} sub-proofs against mock state (${verifiedB.uniqueNullifiers.length} nullifiers; 22 SOL exact total hidden; ${BALANCE_PROOF_HTTP_HEADER} = ${headerB.length} B)`,
    );

    // -------------------------------------------------------------------------
    // Case C: Multi-Asset Portfolio Proof (>= 20 SOL + >= 10,000 USDC in 1 RPC batch)
    // -------------------------------------------------------------------------
    const challengeC = generateBalanceProofChallenge();
    const portfolioClaims = [
      { mint: WSOL_MINT, minThreshold: 20_000_000_000n },
      { mint: USDC_MINT, minThreshold: 10_000_000_000n },
    ];
    const portfolio = await provePortfolioHoldings(prover, {
      keys,
      store,
      rootHistory,
      verifierDomain,
      challenge: challengeC,
      ttlSec: 900,
      claims: portfolioClaims,
    });
    let portfolioRpcBatches = 0;
    const verifiedC = await verifyPortfolioHoldings(
      portfolio.headers,
      {
        verifierDomain,
        challenge: challengeC,
        requireExpiry: true,
        claims: portfolioClaims,
      },
      {
        fetchMultipleAccountsWithOwner: async (addrs) => {
          portfolioRpcBatches += 1;
          return [
            { owner: AUDREN_PROGRAM_ID, data: rootHistoryBytes },
            ...addrs.slice(1).map(() => null),
          ];
        },
      },
    );
    assert.equal(portfolioRpcBatches, 1, 'Portfolio verification must use 1 batched RPC call');
    assert.equal(verifiedC.claims.length, 2);
    const totalPortfolioNullifiers = verifiedC.claims.reduce(
      (sum, claim) => sum + claim.uniqueNullifiers.length,
      0,
    );
    console.log(
      `[3/3 PORTFOLIO · MOCK]       Verified ${verifiedC.claims.length} assets (>= 20 SOL + >= 10,000 USDC; exact 22 SOL & 12,500 USDC hidden) in ${portfolioRpcBatches} batched mock account callback (${totalPortfolioNullifiers} disjoint nullifiers)`,
    );

    // Real Solana 0-byte program-owned spent NullifierPDA immediately fails with NOTE_SPENT
    await assert.rejects(
      () =>
        verifyHoldings(
          headerB,
          {
            mint: WSOL_MINT,
            minThreshold: thresholdLamports,
            verifierDomain,
            challenge: challengeB,
            requireExpiry: true,
          },
          {
            fetchMultipleAccountsWithOwner: async (addrs) => [
              { owner: AUDREN_PROGRAM_ID, data: rootHistoryBytes },
              null, // RootCheckpoint PDA
              { owner: AUDREN_PROGRAM_ID, data: new Uint8Array(0) }, // spent 0-byte nf0 NullifierPDA!
              ...addrs.slice(3).map(() => null),
            ],
          },
        ),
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
