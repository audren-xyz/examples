/**
 * Audren v1 Example — Zero-Indexer Ordinary Solana RPC `CompactWalletStore` & `GlobalRootHistory` Scanner (`@audren-xyz/sdk`).
 *
 * Syncs `PoolState`, active `LaneTreeState` headers, `SubtreePage`, `SubtreeRootPage`, `MemoPage`
 * (`10,240 B`, `96` versioned `106 B` SoA memos/page), and `NullifierPage` PDAs in uniform batched
 * `getMultipleAccounts` calls using zero off-chain indexers (`privacyMode: 'strict'` default with
 * Rendezvous HRW wallet-keyed decoys; pass `AUDREN_PRIVACY_MODE=fast` for opt-in `[0..3,328]` SoA
 * `dataSlice` pre-filtering on large catch-ups over a trusted RPC), and reads live dual-ring
 * `GlobalRootHistory` (`finalized`-first + `confirmed`-fallback) for instant spendability upon
 * confirmation (target ~150ms under Alpenglow) with zero cranks.
 *
 * Run (from `typescript/`):
 *   SOLANA_RPC_URL="https://your-solana-rpc" pnpm scan
 */

import { randomBytes } from 'node:crypto';
import {
  AUDREN_DEFAULT_DEVNET_GATEWAY_URL,
  AUDREN_DEFAULT_GATEWAY_URL,
  AUDREN_PROGRAM_ID,
  AudrenGatewayClient,
  CompactWalletStore,
  ROOT_RING_EPOCH,
  createSolanaRpcBatchFetcher,
  deriveKeysFromSeed,
  deriveRootsPdaSync,
  exportFullViewingKey,
  fetchGlobalRootHistory,
  planAutoOpenPages,
  syncCompactStoreWithRpc,
} from '@audren-xyz/sdk';

const rpcUrl = process.env.SOLANA_RPC_URL ?? process.env.AUDREN_RPC_URL;
if (!rpcUrl) {
  console.error('Set SOLANA_RPC_URL (or AUDREN_RPC_URL) to a Solana Mainnet or Devnet RPC URL.');
  process.exit(1);
}

let seed;
if (process.env.AUDREN_SEED_HEX) {
  const cleanHex = process.env.AUDREN_SEED_HEX.trim().replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]{64}$/.test(cleanHex)) {
    console.error('AUDREN_SEED_HEX must be exactly 64 hex characters (32 bytes).');
    process.exit(1);
  }
  const raw = Buffer.from(cleanHex, 'hex');
  seed = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
} else {
  const raw = randomBytes(32);
  seed = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
}

let keys;
try {
  keys = deriveKeysFromSeed(seed);
} finally {
  seed.fill(0);
}
const fvk = exportFullViewingKey(keys);
const store = new CompactWalletStore(0, 0n);
const fetchBatch = createSolanaRpcBatchFetcher(rpcUrl, 'confirmed');
const rootsPda = deriveRootsPdaSync(0).address;

const privacyMode = process.env.AUDREN_PRIVACY_MODE === 'fast' ? 'fast' : 'strict';
let pool;
let lanes;
let discoveredNotes = 0;
let syncRounds = 0;
let syncComplete = false;
const MAX_SYNC_ROUNDS = 64;
for (;;) {
  const res = await syncCompactStoreWithRpc({
    store,
    fvk,
    fetchBatch,
    privacyMode,
  });
  pool = res.pool;
  lanes = res.lanes;
  discoveredNotes += res.discoveredNotes;
  syncRounds += 1;
  syncComplete = !res.incomplete;
  if (syncComplete || syncRounds >= MAX_SYNC_ROUNDS) break;
}

const unspent = store.unspentNotes();
let rootSummary = null;
try {
  const { history, snapshot, commitment } = await fetchGlobalRootHistory({
    poolId: 0,
    rpcUrl,
    requiredNotes: unspent.map((n) => ({ laneId: n.laneId, leafIndex: n.leafIndex })),
  });
  rootSummary = {
    rootsPda,
    commitment,
    selectedRing: snapshot.ringKind === ROOT_RING_EPOCH ? 'epoch' : 'slot',
    selectedIdx: snapshot.ringIdx,
    snapshotSlot: snapshot.slot.toString(),
    latestSlot: history.latestSlot.toString(),
    stableSlot: history.stableSlot.toString(),
    slotCount: history.slotCount,
    epochCount: history.epochCount,
    epochInterval: history.epochInterval.toString(),
  };
} catch (err) {
  rootSummary = {
    rootsPda,
    status: `unavailable (${err instanceof Error ? err.message : String(err)})`,
  };
}

console.log('=== Audren Pool #0 Ordinary-RPC Sync (Zero Indexer, Zero Cranks; Mainnet & Devnet v1.7.0) ===');
console.log({
  programId: AUDREN_PROGRAM_ID,
  protocolVersion: pool.version,
  privacyMode,
  audrenAddress: keys.address,
  activeLanes: pool.activeLanes,
  paused: pool.paused,
  rootEpochInterval: pool.rootEpochInterval.toString(),
  rootHistory: rootSummary,
  lanes: lanes.map((l) => ({
    laneId: l.laneId,
    nextLeaf: l.nextLeaf.toString(),
    nfCount: l.nfCount.toString(),
    autoOpenCandidates: planAutoOpenPages({
      poolId: 0,
      laneId: l.laneId,
      nextLeaf: l.nextLeaf,
      nfCount: l.nfCount,
      numOutputs: 1,
      numNfs: 0,
    }).length,
  })),
  syncRounds,
  syncComplete,
  discoveredNotes,
  unspentNotes: unspent.length,
});

const cluster =
  process.env.AUDREN_CLUSTER === 'devnet' || process.env.AUDREN_CLUSTER === 'mainnet'
    ? process.env.AUDREN_CLUSTER
    : /devnet/i.test(rpcUrl)
      ? 'devnet'
      : 'mainnet';

try {
  const defaultGatewayUrl =
    cluster === 'devnet' ? AUDREN_DEFAULT_DEVNET_GATEWAY_URL : AUDREN_DEFAULT_GATEWAY_URL;
  const gateway = new AudrenGatewayClient(process.env.AUDREN_GATEWAY_URL ?? defaultGatewayUrl);
  const info = await gateway.getInfo(cluster);
  console.log('\n=== Audren Gateway Info ===');
  console.log({
    gatewayUrl: gateway.baseUrl,
    spec: info.spec ?? null,
    protocolVersion: info.protocolVersion,
    cluster: info.cluster,
    rootsPda: info.rootsPda ?? rootsPda,
    relayerPubkey: info.relayerPubkey,
    relayerShieldedAddress: info.relayerShieldedAddress ?? null,
    screeningEnabled: info.policy?.screeningEnabled ?? null,
    noteRentPerLeafLamports: info.rentSchedule?.noteRentPerLeafLamports ?? null,
  });
} catch (err) {
  console.log(`\n(Gateway info check skipped: ${err instanceof Error ? err.message : String(err)})`);
}
