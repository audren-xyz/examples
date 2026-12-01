/**
 * Audren v1 Example — Mode 3 Live Zero-Knowledge Proof of Holdings & Threshold Proofs
 * (`audren-balance-proof/v1`).
 *
 * Demonstrates BOTH core privacy-preserving holdings primitives completely standalone:
 *   1. Hidden Asset Ownership (`>= 1` unit): prove "I currently hold shielded SOL" without
 *      revealing your balance (8 SOL note / 22 SOL total stays completely hidden).
 *   2. Multi-Note Threshold Holdings (`>= 20 SOL` across 4 fragmented notes = 8 + 7 + 4 + 3 = 22 SOL):
 *      proves live unspent solvency across 2 disjoint Groth16 sub-proofs with ZERO on-chain
 *      consolidation, encodes the compact `X-Audren-Holdings-Proof` HTTP header, and verifies it
 *      using pure-JS `@noble/curves/bn254` (ZERO WASM on the verifier side!) plus live
 *      `GlobalRootHistory` + 0-byte `NullifierPDA` unspentness checks (including SystemProgram
 *      dust-griefing defense and spent-note rejection).
 */

import assert from 'node:assert/strict';
import {
  AUDREN_PROGRAM_ID,
  BALANCE_PROOF_HTTP_HEADER,
  ROOT_ENTRY_LEN,
  ROOT_HISTORY_LEN,
  ROOT_RING_SLOT,
  RT_OFF_BUMP,
  RT_OFF_EPOCH_COUNT,
  RT_OFF_EPOCH_CURSOR,
  RT_OFF_EPOCH_INTERVAL,
  RT_OFF_LATEST_SLOT,
  RT_OFF_POOL_ID,
  RT_OFF_SLOT_COUNT,
  RT_OFF_SLOT_CURSOR,
  RT_OFF_SLOT_RING,
  RT_OFF_VERSION,
  WSOL_MINT,
  ZERO_HASHES_4ARY,
  base58Decode,
  buildHistoricalWitness4Ary,
  computeMerkleRoot4Ary,
  computeNoteCommitment,
  decodeBalanceProofHeader,
  deriveAssetId,
  deriveKeysFromSeed,
  deriveStealthOwner,
  encodeBalanceProofHeader,
  frToBeBytes,
  generateBalanceProofChallenge,
  getBalanceProofRpcAccounts,
  planThresholdBalanceProof,
  verifyThresholdBalanceProofOnChain,
} from '@audren-xyz/sdk';
import {
  AudrenWasmProver,
  proveAssetOwnership,
  proveThresholdBalance,
} from '@audren-xyz/sdk/prover';

function buildMockGlobalRootHistory(poolId, slotIdx, superRootBytes, latestSlot = 500_000n) {
  const buf = new Uint8Array(ROOT_HISTORY_LEN);
  const dv = new DataView(buf.buffer);
  buf.set([65, 85, 68, 49, 82, 84, 48, 49], 0); // "AUD1RT01"
  buf[RT_OFF_VERSION] = 1;
  buf[RT_OFF_BUMP] = 254;
  dv.setUint16(RT_OFF_SLOT_CURSOR, slotIdx, true);
  dv.setUint32(RT_OFF_POOL_ID, poolId, true);
  dv.setUint16(RT_OFF_EPOCH_CURSOR, 0, true);
  dv.setUint16(RT_OFF_SLOT_COUNT, slotIdx + 1, true);
  dv.setUint16(RT_OFF_EPOCH_COUNT, 1, true);
  dv.setBigUint64(RT_OFF_LATEST_SLOT, latestSlot, true);
  dv.setBigUint64(RT_OFF_EPOCH_INTERVAL, 32n, true);
  const off = RT_OFF_SLOT_RING + slotIdx * ROOT_ENTRY_LEN;
  buf.set(superRootBytes, off);
  dv.setBigUint64(off + 32, latestSlot, true);
  return buf;
}

async function main() {
  console.log('=== Audren v1 Mode 3: Live ZK Proof of Holdings & Threshold Proofs ===');

  // Production wallets MUST generate seeds from crypto.getRandomValues(new Uint8Array(32)).
  const seed = new Uint8Array(32).fill(0x55);
  const keys = deriveKeysFromSeed(seed);
  const wsolBytes = base58Decode(WSOL_MINT);
  const assetId = deriveAssetId(wsolBytes);

  // Build 4 fragmented unspent shielded notes on lane 0: 8 + 7 + 4 + 3 = 22 SOL total.
  const amounts = [
    8_000_000_000n,
    7_000_000_000n,
    4_000_000_000n,
    3_000_000_000n,
  ];
  const notes = amounts.map((amount, idx) => {
    const tweakFr = BigInt(100 + idx);
    const blindingFr = BigInt(900 + idx);
    const stealthOwnerFr = deriveStealthOwner(keys.spendPk, tweakFr);
    const commitmentFr = computeNoteCommitment(stealthOwnerFr, assetId, amount, blindingFr);
    return {
      poolId: 0,
      laneId: 0,
      leafIndex: BigInt(idx),
      tweak: frToBeBytes(tweakFr),
      blinding: frToBeBytes(blindingFr),
      stealthOwner: frToBeBytes(stealthOwnerFr),
      mint: wsolBytes,
      assetId: frToBeBytes(assetId),
      amount,
      commitment: frToBeBytes(commitmentFr),
      commitmentFr,
      nullifier: new Uint8Array(32),
      spent: false,
    };
  });

  // Compute exact 4-ary Depth-20 Merkle paths & superRoot for all 4 notes.
  const laneLeaves = notes.map((n) => n.commitmentFr);
  const emptyLaneRoots = Array.from({ length: 16 }, () => ZERO_HASHES_4ARY[18]);
  const paths = notes.map((n) =>
    buildHistoricalWitness4Ary({
      laneId: 0,
      targetLeafIdx: n.leafIndex,
      laneRoots: emptyLaneRoots,
      laneLeafCount: BigInt(laneLeaves.length),
      finalizedSubtreeRoots: [],
      targetPageLeaves: laneLeaves,
      frontierPageLeaves: laneLeaves,
    }),
  );
  const superRootFr = computeMerkleRoot4Ary(paths[0], notes[0].commitmentFr);
  const superRootBe = frToBeBytes(superRootFr);
  for (let i = 1; i < notes.length; i++) {
    assert.equal(computeMerkleRoot4Ary(paths[i], notes[i].commitmentFr), superRootFr);
  }

  const prover = await AudrenWasmProver.init();
  try {
    const nowSec = Math.floor(Date.now() / 1000);
    const verifierDomain = 'dex.example';
    const rootHistoryBytes = buildMockGlobalRootHistory(0, 0, superRootBe, 500_000n);

    // -------------------------------------------------------------------------
    // Case A: Hidden Asset Ownership ("I hold SOL, exact balance hidden")
    // -------------------------------------------------------------------------
    const challengeA = generateBalanceProofChallenge();
    const ownershipProof = await proveAssetOwnership(prover, {
      keys,
      mint: WSOL_MINT,
      verifierDomain,
      challenge: challengeA,
      expiresAtUnix: nowSec + 900,
      subInputs: [
        {
          notes: [notes[0]],
          merklePaths: [paths[0]],
          subThreshold: 1n,
          superRoot: superRootFr,
          rootRingKind: ROOT_RING_SLOT,
          rootRingIdx: 0,
        },
      ],
    });
    const verifiedA = await verifyThresholdBalanceProofOnChain(
      ownershipProof,
      {
        programId: AUDREN_PROGRAM_ID,
        poolId: 0,
        mint: WSOL_MINT,
        minThreshold: 1n,
        verifierDomain,
        challenge: challengeA,
        nowUnix: nowSec,
        requireExpiry: true,
      },
      {
        fetchMultipleAccounts: async (addrs) => {
          // 1st account = GlobalRootHistory; remaining = NullifierPDAs (null = unspent)
          return [rootHistoryBytes, ...addrs.slice(1).map(() => null)];
        },
      },
    );
    console.log(
      `[1/2 HIDDEN ASSET] Verified live unspent WSOL ownership (>= ${verifiedA.provenThreshold} lamport; 8 SOL actual balance hidden, ${verifiedA.uniqueNullifiers.length} padded nullifiers)`,
    );

    // -------------------------------------------------------------------------
    // Case B: Multi-Note Threshold Holdings (prove >= 20 SOL across 4 notes)
    // -------------------------------------------------------------------------
    const thresholdLamports = 20_000_000_000n; // 20 SOL
    const plan = planThresholdBalanceProof(notes, thresholdLamports);
    assert.ok(plan, '4 notes totaling 22 SOL must cover >= 20 SOL');
    const challengeB = generateBalanceProofChallenge();

    const pathByLeaf = new Map(notes.map((n, i) => [n.leafIndex, paths[i]]));
    const thresholdProof = await proveThresholdBalance(prover, {
      keys,
      mint: WSOL_MINT,
      minThreshold: thresholdLamports,
      verifierDomain,
      challenge: challengeB,
      expiresAtUnix: nowSec + 900,
      subInputs: plan.chunks.map((chunk) => ({
        notes: chunk.notes,
        merklePaths: chunk.notes.map((n) => pathByLeaf.get(n.leafIndex)),
        subThreshold: chunk.subThreshold,
        superRoot: superRootFr,
        rootRingKind: ROOT_RING_SLOT,
        rootRingIdx: 0,
      })),
    });

    // Encode compact base64url HTTP header for Gateway / API integration
    const headerValue = encodeBalanceProofHeader(thresholdProof);
    const decodedFromHeader = decodeBalanceProofHeader(headerValue);
    const rpcAccounts = getBalanceProofRpcAccounts(decodedFromHeader);

    // Verify with pure-JS @noble/curves/bn254 (ZERO WASM!) + real Solana 0-byte NullifierPDA semantics
    // (1-lamport SystemProgram dust is filtered by owner to null; real spent NullifierPDA is 0 bytes owned by AUDREN_PROGRAM_ID)
    const verifiedB = await verifyThresholdBalanceProofOnChain(
      decodedFromHeader,
      {
        programId: AUDREN_PROGRAM_ID,
        poolId: 0,
        mint: WSOL_MINT,
        minThreshold: thresholdLamports,
        verifierDomain,
        challenge: challengeB,
        nowUnix: nowSec,
        requireExpiry: true,
      },
      {
        fetchMultipleAccounts: async (addrs) => {
          assert.equal(addrs.length, rpcAccounts.allAddresses.length);
          // Unspent NullifierPDAs (including SystemProgram 1-lamport dust filtered by owner) return null
          return [rootHistoryBytes, ...addrs.slice(1).map(() => null)];
        },
      },
    );
    console.log(
      `[2/2 THRESHOLD]    Verified live unspent >= ${Number(verifiedB.provenThreshold) / 1e9} SOL across ${verifiedB.subProofCount} sub-proofs (${verifiedB.uniqueNullifiers.length} nullifiers; 22 SOL exact total hidden; ${BALANCE_PROOF_HTTP_HEADER} = ${headerValue.length} B)`,
    );

    // Confirm real Solana 0-byte program-owned spent NullifierPDA immediately fails verification
    await assert.rejects(
      () =>
        verifyThresholdBalanceProofOnChain(
          decodedFromHeader,
          {
            programId: AUDREN_PROGRAM_ID,
            poolId: 0,
            mint: WSOL_MINT,
            minThreshold: thresholdLamports,
            verifierDomain,
            challenge: challengeB,
            nowUnix: nowSec,
            requireExpiry: true,
          },
          {
            fetchMultipleAccounts: async (addrs) => [
              rootHistoryBytes,
              new Uint8Array(0),
              ...addrs.slice(2).map(() => null),
            ],
          },
        ),
      /already spent/,
    );
    console.log('[NEGATIVE CHECK]   Spent 0-byte NullifierPDA -> REJECTED as expected');
  } finally {
    prover.dispose();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
