/**
 * Audren Example — Zero-Indexer Ordinary Solana RPC `CompactWalletStore` & `GlobalRootHistory` Scanner (`@audren-xyz/sdk`).
 *
 * Hash-based note ownership, hybrid post-quantum confidentiality for
 * supported recipient memos, and classical BLS12-381 spend soundness.
 *
 * Syncs `PoolState`, `TreeState` (`4,816 B` unified `H = 26` Redundant Binary Forest),
 * `BundlePage`, `SiblingPage`, `SubrootPage`, `MemoPage` (`80` memos/page), `KemEnvelopePage`
 * (`9` `1,120 B` X-Wing capsules/page), and `NullifierPage` PDAs in uniform batched
 * `getMultipleAccounts` calls using zero off-chain indexers (`privacyMode: 'strict'` default with
 * fresh per-sync CSPRNG Rendezvous HRW decoys), and reads live dual-ring `GlobalRootHistory` (`10,144 B`)
 * for instant spendability upon confirmation with zero cranks.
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
  deriveKeysFromSeed,
  deriveRootsPdaSync,
  exportFullViewingKey,
  fetchPoolState,
  planAutoOpenPages,
  syncCompactWalletStoreRpc,
} from '@audren-xyz/sdk';

function formatSanitizedError(err) {
  const parts = [];
  const seen = new Set();
  let cur = err;
  while (cur !== undefined && cur !== null && !seen.has(cur) && parts.length < 4) {
    seen.add(cur);
    const msg = cur instanceof Error ? cur.message : String(cur);
    if (msg) parts.push(msg.replace(/https?:\/\/\S+/gi, '[redacted-url]'));
    cur = cur instanceof Error ? cur.cause : undefined;
  }
  return parts.join(' | ') || 'Unknown error';
}

async function main() {
  const rpcUrl = process.env.SOLANA_RPC_URL ?? process.env.AUDREN_RPC_URL;
  if (!rpcUrl) {
    console.error('Set SOLANA_RPC_URL (or AUDREN_RPC_URL) to a Solana Mainnet or Devnet RPC URL.');
    process.exit(1);
  }

  let seed;
  let usingEphemeralSeed = false;
  if (process.env.AUDREN_SEED_HEX) {
    const cleanHex = process.env.AUDREN_SEED_HEX.trim().replace(/^0x/i, '');
    if (!/^[0-9a-fA-F]{64}$/.test(cleanHex)) {
      console.error('AUDREN_SEED_HEX must be exactly 64 hex characters (32 bytes).');
      process.exit(1);
    }
    const raw = Buffer.from(cleanHex, 'hex');
    seed = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
  } else {
    usingEphemeralSeed = true;
    const raw = randomBytes(32);
    seed = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
  }

  let keys;
  try {
    keys = deriveKeysFromSeed(seed);
  } finally {
    seed.fill(0);
  }
  if (usingEphemeralSeed) {
    console.warn(
      '[Note] AUDREN_SEED_HEX not set: scanning with a fresh ephemeral random wallet (0 personal notes expected). Pass AUDREN_SEED_HEX to inspect an existing vault.',
    );
  }
  const fvk = exportFullViewingKey(keys);
  const store = new CompactWalletStore(0, 0n);
  const rootsPda = deriveRootsPdaSync(0).address;
  const privacyMode = process.env.AUDREN_PRIVACY_MODE === 'fast' ? 'fast' : 'strict';

  const MAINNET_GENESIS_HASH = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d';
  const DEVNET_GENESIS_HASH = 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG';

  async function detectClusterFromRpc(url) {
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getGenesisHash', params: [] }),
      });
      const body = await res.json().catch(() => null);
      if (body?.result === DEVNET_GENESIS_HASH) return 'devnet';
      if (body?.result === MAINNET_GENESIS_HASH) return 'mainnet';
    } catch {
      // fall through
    }
    return null;
  }

  // Always verify RPC cluster genesis FIRST before scanning pool accounts.
  const verifiedCluster = await detectClusterFromRpc(rpcUrl);
  if (!verifiedCluster) {
    throw new Error(
      'Unable to verify cluster from RPC getGenesisHash (verify SOLANA_RPC_URL points to Solana Mainnet or Devnet).',
    );
  }
  const envCluster = process.env.AUDREN_CLUSTER;
  if (envCluster !== undefined && envCluster !== '') {
    if (envCluster !== 'devnet' && envCluster !== 'mainnet') {
      throw new Error(`Invalid AUDREN_CLUSTER=${JSON.stringify(envCluster)} (expected "mainnet" or "devnet").`);
    }
    if (envCluster !== verifiedCluster) {
      throw new Error(
        `AUDREN_CLUSTER=${envCluster} disagrees with SOLANA_RPC_URL genesis hash (verified ${verifiedCluster}); refusing mixed-cluster scan.`,
      );
    }
  }
  const cluster = verifiedCluster;

  const pool = await fetchPoolState(rpcUrl, 0, AUDREN_PROGRAM_ID, { commitment: 'confirmed' });
  if (!pool) {
    console.error('Pool #0 is not initialized on this RPC cluster.');
    process.exit(1);
  }

  let syncRes;
  let discoveredNotes = 0;
  let syncRounds = 0;
  const maxRoundsEnv = process.env.AUDREN_MAX_ROUNDS?.trim();
  let maxSyncRounds = Number.POSITIVE_INFINITY;
  if (maxRoundsEnv !== undefined && maxRoundsEnv.length > 0) {
    if (!/^[1-9]\d*$/.test(maxRoundsEnv)) {
      console.error(
        `Invalid AUDREN_MAX_ROUNDS="${maxRoundsEnv}" (expected a canonical positive integer without leading zeros).`,
      );
      process.exit(1);
    }
    const parsedMax = Number(maxRoundsEnv);
    if (!Number.isSafeInteger(parsedMax) || parsedMax < 1) {
      console.error(`Invalid AUDREN_MAX_ROUNDS="${maxRoundsEnv}" (exceeds Number.MAX_SAFE_INTEGER).`);
      process.exit(1);
    }
    maxSyncRounds = parsedMax;
  }
  for (;;) {
    const prevMemo = store.nextMemoIndex;
    const prevNf = store.nextNfIndex;
    const prevFrontier = store.frontierBundleStart + BigInt(store.frontierBundles.length);
    syncRes = await syncCompactWalletStoreRpc(rpcUrl, store, fvk, {
      commitment: 'confirmed',
      privacyMode,
    });
    discoveredNotes += syncRes.discoveredNotes;
    syncRounds += 1;
    const progressed =
      store.nextMemoIndex > prevMemo ||
      store.nextNfIndex > prevNf ||
      store.frontierBundleStart + BigInt(store.frontierBundles.length) > prevFrontier;
    if (syncRes.fullyCaughtUp || syncRounds >= maxSyncRounds || !progressed) break;
  }

  const unspent = syncRes.fullyCaughtUp ? store.unspentNotes() : null;
  const tree = syncRes.treeHeader;
  const history = syncRes.rootHistory;

  console.log('=== Pool #0 Ordinary-RPC Sync (Zero Indexer, Zero Cranks; BLS12-381 + X-Wing) ===');
  console.log({
    programId: AUDREN_PROGRAM_ID,
    protocolVersion: pool.version,
    privacyMode,
    shortAddress: keys.shortAddress,
    paused: pool.paused,
    vkId: pool.vkId,
    rootEpochInterval: pool.rootEpochInterval.toString(),
    rootHistory: {
      rootsPda,
      latestSlot: history.latestSlot.toString(),
      stableSlot: history.stableSlot.toString(),
      slotCount: history.slotCount,
      epochCount: history.epochCount,
      epochInterval: history.epochInterval.toString(),
    },
    tree: {
      nextBundleIndex: tree.nextBundleIndex.toString(),
      nextSiblingIndex: tree.nextSiblingIndex.toString(),
      nextMemoIndex: tree.nextMemoIndex.toString(),
      nextKemIndex: tree.nextKemIndex.toString(),
      nfCount: tree.nfCount.toString(),
      subrootCount: tree.subrootCount.toString(),
      autoOpenCandidates: planAutoOpenPages({
        poolId: 0,
        tree,
        numBundles: 1,
        numSiblings: 0,
        numMemos: 1,
        numKems: 1,
        numNfs: 0,
      }).length,
    },
    syncRounds,
    fullyCaughtUp: syncRes.fullyCaughtUp,
    discoveredNotes,
    unspentNotes: unspent !== null ? unspent.length : null,
  });
  if (!syncRes.fullyCaughtUp) {
    console.error(
      `WARNING: Wallet scan stopped before catching up after ${syncRounds} rounds; unspent balance withheld. Re-run with higher AUDREN_MAX_ROUNDS or persist a CompactWalletStore checkpoint.`,
    );
    process.exitCode = 1;
  }

  try {
    const defaultGatewayUrl =
      cluster === 'devnet' ? AUDREN_DEFAULT_DEVNET_GATEWAY_URL : AUDREN_DEFAULT_GATEWAY_URL;
    const gateway = new AudrenGatewayClient(process.env.AUDREN_GATEWAY_URL ?? defaultGatewayUrl);
    const info = await gateway.getInfo(cluster);
    console.log('\n=== Audren Gateway Info ===');
    const safeGatewayOrigin = (() => {
      try {
        return new URL(gateway.baseUrl).origin;
      } catch {
        return '[redacted-url]';
      }
    })();
    console.log({
      gatewayOrigin: safeGatewayOrigin,
      spec: info.spec ?? null,
      protocolVersion: info.protocolVersion,
      cluster: info.cluster,
      feeModel: info.feeModel ?? null,
      acceptedFeeMints: info.acceptedFeeMints ?? [],
      rootsPda: info.rootsPda ?? rootsPda,
      rootHistoryVkId: info.rootHistory?.vkId ?? null,
      capabilities: info.capabilities ?? [],
      relayerPubkey: info.relayerPubkey,
      relayerShieldedAddress: info.relayerShieldedAddress ?? null,
      screeningEnabled: info.policy?.screeningEnabled ?? null,
      noteRentPerLeafLamports: info.rentSchedule?.noteRentPerLeafLamports ?? null,
      kemRentPerCapsuleLamports: info.rentSchedule?.kemRentPerCapsuleLamports ?? null,
    });
    if (Array.isArray(info.capabilities) && info.capabilities.includes('fee-quote')) {
      try {
        const needsSelfPayMint = Boolean(
          info.relayerShieldedAddress && info.feeModel !== 'free' && info.feeModel !== 'offchain',
        );
        let quote = null;
        let lastQuoteErr = null;
        if (needsSelfPayMint) {
          const candidateMints =
            Array.isArray(info.acceptedFeeMints) && info.acceptedFeeMints.length > 0
              ? info.acceptedFeeMints
              : ['So11111111111111111111111111111111111111112'];
          for (const mint of candidateMints) {
            try {
              quote = await gateway.getFeeQuote({ cluster, op: 'transfer', poolId: 0, mint });
              lastQuoteErr = null;
              break;
            } catch (err) {
              lastQuoteErr = err;
            }
          }
          if (!quote && lastQuoteErr) throw lastQuoteErr;
        } else {
          // Omit `mint` on sponsored/free private transfers so the gateway never learns the token mint.
          quote = await gateway.getFeeQuote({ cluster, op: 'transfer', poolId: 0 });
        }
        console.log('=== Audren Gateway Sample Fee Quote ===');
        // Note: in `hybrid` mode, when sponsored quota is exhausted, `/v1/fee-quote` falls back to
        // `billingMode: "self_paying"` (`feeBps: 0`, `maxFeeBps: null`) only when the requested
        // mint/op is self-pay-eligible (for private transfers, requires Gateway `RELAYER_FVK_JSON`);
        // otherwise the Gateway returns `429 RATE_LIMITED` with `Retry-After`.
        console.log({
          billingMode: quote.billingMode,
          feeSide: quote.feeSide,
          feeMint: quote.feeMint,
          relayerFee: quote.relayerFee,
          minFlatFeeUnits: quote.minFlatFeeUnits,
          feeBps: quote.feeBps,
          maxFeeBps: quote.maxFeeBps,
        });
      } catch (quoteErr) {
        console.log(`\n(Gateway sample fee quote skipped: ${formatSanitizedError(quoteErr)})`);
      }
    }
  } catch (err) {
    console.log(`\n(Gateway info check skipped: ${formatSanitizedError(err)})`);
  }
}

main().catch((err) => {
  console.error(`RPC scan failed: ${formatSanitizedError(err)}`);
  process.exit(1);
});
