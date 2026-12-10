/**
 * Offline mock-RPC + mock-Gateway smoke test for `rpc-scanner/index.mjs`.
 *
 * Exercises the full `rpc-scanner` runtime path (cluster genesis verification,
 * PoolState/TreeState/GlobalRootHistory sync, auto-OpenPage planning, Gateway
 * `/v1/info`, and `/v1/fee-quote` mint omission on sponsored transfers) with zero
 * external network dependencies.
 */

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  AUDREN_PROGRAM_ID,
  DEFAULT_ROOT_EPOCH_INTERVAL,
  PL_OFF_BUMP,
  PL_OFF_MAGIC,
  PL_OFF_POOL_ID,
  PL_OFF_ROOT_EPOCH_INTERVAL,
  PL_OFF_VERSION,
  POOL_MAGIC,
  POOL_STATE_LEN,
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
  TREE_MAGIC,
  TREE_STATE_LEN,
  TR_OFF_BUMP,
  TR_OFF_MAGIC,
  TR_OFF_POOL_ID,
  TR_OFF_RENT_BUMP,
  TR_OFF_VERSION,
  VK_ID_DEFAULT,
  derivePoolPdaSync,
  deriveRentVaultPdaSync,
  deriveRootsPdaSync,
  deriveTreePdaSync,
} from '@audren-xyz/sdk';

const execFileAsync = promisify(execFile);
const DEVNET_GENESIS_HASH = 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG';

function buildEmptyPoolAccounts() {
  const poolPda = derivePoolPdaSync(0);
  const treePda = deriveTreePdaSync(0);
  const rootsPda = deriveRootsPdaSync(0);
  const rentVaultPda = deriveRentVaultPdaSync(0);
  const enc = new TextEncoder();

  const poolBuf = new Uint8Array(POOL_STATE_LEN);
  const pdv = new DataView(poolBuf.buffer);
  poolBuf.set(enc.encode(POOL_MAGIC), PL_OFF_MAGIC);
  poolBuf[PL_OFF_VERSION] = PROTOCOL_VERSION;
  poolBuf[PL_OFF_BUMP] = poolPda.bump;
  pdv.setUint32(PL_OFF_POOL_ID, 0, true);
  pdv.setBigUint64(PL_OFF_ROOT_EPOCH_INTERVAL, DEFAULT_ROOT_EPOCH_INTERVAL, true);

  const treeBuf = new Uint8Array(TREE_STATE_LEN);
  const tdv = new DataView(treeBuf.buffer);
  treeBuf.set(enc.encode(TREE_MAGIC), TR_OFF_MAGIC);
  treeBuf[TR_OFF_VERSION] = PROTOCOL_VERSION;
  treeBuf[TR_OFF_BUMP] = treePda.bump;
  treeBuf[TR_OFF_RENT_BUMP] = rentVaultPda.bump;
  tdv.setUint32(TR_OFF_POOL_ID, 0, true);

  const rootsBuf = new Uint8Array(ROOT_HISTORY_LEN);
  const rdv = new DataView(rootsBuf.buffer);
  rootsBuf.set(enc.encode(ROOTS_MAGIC), RT_OFF_MAGIC);
  rootsBuf[RT_OFF_VERSION] = PROTOCOL_VERSION;
  rootsBuf[RT_OFF_BUMP] = rootsPda.bump;
  rootsBuf[RT_OFF_VK_ID] = VK_ID_DEFAULT;
  rdv.setUint32(RT_OFF_POOL_ID, 0, true);
  rdv.setUint16(RT_OFF_SLOT_CURSOR, 0, true);
  rdv.setUint16(RT_OFF_EPOCH_CURSOR, 0, true);
  rdv.setUint16(RT_OFF_SLOT_COUNT, 1, true);
  rdv.setUint16(RT_OFF_EPOCH_COUNT, 1, true);
  rdv.setBigUint64(RT_OFF_LATEST_SLOT, 100n, true);
  rdv.setBigUint64(RT_OFF_STABLE_EPOCH_ID, 1n, true);
  rdv.setBigUint64(RT_OFF_STABLE_SLOT, 100n, true);
  rdv.setBigUint64(RT_OFF_EPOCH_INTERVAL, DEFAULT_ROOT_EPOCH_INTERVAL, true);
  rootsBuf.fill(0, RT_OFF_LATEST_SHA256_ROOT, RT_OFF_LATEST_SHA256_ROOT + 32);
  // Compressed BLS12-381 G1 identity point (infinity = 0xc0 || 0x00 * 47)
  const g1Identity = new Uint8Array(48);
  g1Identity[0] = 0xc0;
  rootsBuf.set(g1Identity, RT_OFF_SLOT_RING);
  rdv.setBigUint64(RT_OFF_SLOT_RING + 48, 100n, true);
  rootsBuf.set(g1Identity, RT_OFF_EPOCH_RING);
  rdv.setBigUint64(RT_OFF_EPOCH_RING + 80, 100n, true);

  const mkAcc = (buf) => ({
    lamports: 10_000_000,
    owner: AUDREN_PROGRAM_ID,
    executable: false,
    rentEpoch: 0,
    data: [Buffer.from(buf).toString('base64'), 'base64'],
  });

  return {
    poolPda: poolPda.address,
    rootsPda: rootsPda.address,
    accounts: new Map([
      [poolPda.address, mkAcc(poolBuf)],
      [treePda.address, mkAcc(treeBuf)],
      [rootsPda.address, mkAcc(rootsBuf)],
    ]),
  };
}

async function main() {
  const { rootsPda, accounts } = buildEmptyPoolAccounts();
  let sawFeeQuote = false;
  let feeQuoteSearchParams = null;

  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (req.method === 'POST' && url.pathname === '/rpc') {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const handleOne = (item) => {
          if (item.method === 'getGenesisHash') {
            return { jsonrpc: '2.0', id: item.id, result: DEVNET_GENESIS_HASH };
          }
          if (item.method === 'getAccountInfo') {
            const addr = item.params?.[0];
            return {
              jsonrpc: '2.0',
              id: item.id,
              result: { context: { slot: 100 }, value: accounts.get(addr) ?? null },
            };
          }
          if (item.method === 'getMultipleAccounts') {
            const addrs = item.params?.[0] ?? [];
            return {
              jsonrpc: '2.0',
              id: item.id,
              result: { context: { slot: 100 }, value: addrs.map((a) => accounts.get(a) ?? null) },
            };
          }
          return { jsonrpc: '2.0', id: item.id, error: { code: -32601, message: `Unsupported ${item.method}` } };
        };
        const reply = Array.isArray(body) ? body.map(handleOne) : handleOne(body);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(reply));
      });
      return;
    }

    if (req.method === 'GET' && url.pathname === '/v1/info') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: true,
          spec: 'audren-gateway/v1',
          configured: true,
          protocolVersion: PROTOCOL_VERSION,
          programId: AUDREN_PROGRAM_ID,
          allowedPoolIds: [0],
          cluster: 'devnet',
          feeModel: 'hybrid',
          acceptedFeeMints: ['So11111111111111111111111111111111111111112'],
          rootsPda,
          rootHistory: { poolId: 0, pda: rootsPda, rootsPda, vkId: VK_ID_DEFAULT },
          capabilities: ['auto-open-page', 'v1-tx', 'fee-quote'],
          relayerPubkey: '11111111111111111111111111111111',
          relayerPubkeys: ['11111111111111111111111111111111'],
          feeOwner: '11111111111111111111111111111111',
          relayerShieldedAddress: null,
          balanceSol: null,
          lowBalance: false,
          auth: { mode: 'none', required: false, infoRequiresAuth: false },
          limits: {
            maxBodyBytes: 32768,
            maxTxOutflowLamports: '100000000',
            maxPriorityFeeLamports: '10000000',
            sponsoredPerIpPerHour: 10,
            sponsoredPerIpPerDay: 50,
            sponsoredCooldownSec: 5,
            selfPayPerIpPer10m: 60,
          },
          policy: {
            geoRestricted: false,
            screeningEnabled: false,
            allowPublicOnboardingSubsidy: true,
            allowMicroSubsidy: true,
            allowedTargetPrograms: null,
          },
          rentSchedule: {
            nullifierRentLamports: '890880',
            nfPageRentPerNfLamports: '115000',
            noteRentPerLeafLamports: '1000',
            kemRentPerCapsuleLamports: '2000',
            ataRentLamports: '2039280',
            swapBaselineLamports: '50000',
          },
        }),
      );
      return;
    }

    if (req.method === 'GET' && url.pathname === '/v1/fee-quote') {
      sawFeeQuote = true;
      feeQuoteSearchParams = url.searchParams;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          ok: true,
          cluster: 'devnet',
          op: 'transfer',
          relayerPubkey: '11111111111111111111111111111111',
          feeOwner: '11111111111111111111111111111111',
          billingMode: 'sponsored',
          feeSide: 'shielded_cm2',
          feeMint: 'So11111111111111111111111111111111111111112',
          feeTokenProgram: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
          feeDecimals: 9,
          feeRecipient: null,
          feeShieldedAddress: null,
          feeRecipientExists: false,
          needsFeeAtaSetup: false,
          relayerFee: '0',
          minFlatFeeUnits: '0',
          feeBps: 0,
          maxFeeBps: null,
          estimatedRelayCostLamports: '1000000',
          estimatedRelayCostUsd: null,
          validUntilUnix: Math.floor(Date.now() / 1000) + 120,
          reason: 'Private transfer sponsored under onboarding rate limits.',
        }),
      );
      return;
    }

    res.writeHead(404).end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;
  try {
    const scriptPath = fileURLToPath(new URL('./index.mjs', import.meta.url));
    const { stdout } = await execFileAsync(process.execPath, [scriptPath], {
      env: {
        ...process.env,
        AUDREN_CLUSTER: 'devnet',
        AUDREN_SEED_HEX: '',
        AUDREN_PRIVACY_MODE: 'strict',
        SOLANA_RPC_URL: `${base}/rpc`,
        AUDREN_GATEWAY_URL: base,
      },
    });
    assert.ok(stdout.includes('=== Pool #0 Ordinary-RPC Sync'), `missing sync header:\n${stdout}`);
    assert.ok(stdout.includes('=== Audren Gateway Sample Fee Quote ==='), `missing fee-quote section:\n${stdout}`);
    assert.equal(sawFeeQuote, true, 'expected /v1/fee-quote call');
    assert.equal(feeQuoteSearchParams?.get('op'), 'transfer');
    assert.equal(feeQuoteSearchParams?.get('poolId'), '0');
    assert.equal(
      feeQuoteSearchParams?.has('mint'),
      false,
      'sponsored transfer quote must omit mint query parameter',
    );
    console.log('rpc-scanner offline mock smoke test PASSED.');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
