/**
 * A private swap: a note pays into a one-time escrow, a DEX aggregator trades there, and the proceeds come back as a new
 * private note. `AudrenSwapRouter` asks Jupiter, bloXroute, Titan, DFlow, OKX and Bedrock (those you have keys for) or an
 * adapter of your own, tests the routes on the current chain state, and returns the best one that works.
 *
 *   node examples/private-swap.mjs                        offline: aggregators and chain are made up here
 *   node examples/private-swap.mjs --live                 real quotes and a real test run on mainnet; sends nothing
 *   node examples/private-swap.mjs --live --venue=titan   one aggregator, with its key in the environment (see below)
 *
 * `--live` reads SOLANA_RPC_URL. Use your own RPC: the public one refuses most of these requests.
 */
import assert from "node:assert/strict";
import {
  AudrenSwapRouter,
  AudrenWallet,
  DEFAULT_PROGRAM_ID,
  JUPITER_V6_PROGRAM_ID,
  SPL_TOKEN_PROGRAM_ID,
  SUITE_1IN_UNION,
  SYSTEM_PROGRAM_ID,
  SolanaRpcClient,
  TITAN_ROUTER_PROGRAM_ID,
  TKT_FLAGS,
  USDC_MINT,
  WSOL_MINT,
  assetVaultPda,
  associatedTokenAddress,
  base58Decode,
  base58Encode,
  bytesToBase64,
  computeTicketOpenCtx,
  deriveAssetId,
  deriveDefiEphemeralRandom,
  encodeDefiRecBundle,
  planArbitraryEscrowCpi,
  sha256Slices,
  utf8,
  vaultAtaPda,
  vaultAuthPda,
} from "@audren-xyz/sdk";
import { mockAssetVault } from "../../../audren/packages/sdk/test/mock-ledger.mjs";

const args = process.argv.slice(2);
const live = args.includes("--live");
const provider = args.find((a) => a.startsWith("--venue="))?.slice("--venue=".length) ?? "auto";

const wallet = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x41));
// In a real swap: the nullifier of the note that pays.
const nf1 = sha256Slices(utf8("nullifier of the note that pays"));
// Everything secret about this one swap. The seed derives it again, so nothing of it needs to be stored.
const swap = deriveDefiEphemeralRandom(wallet.spendSk, wallet.defiViewKey);
const amount = 10_000_000n; // 0.01 SOL, held as wrapped SOL

const env = process.env;
const router = new AudrenSwapRouter(
  DEFAULT_PROGRAM_ID,
  live
    ? {
        jupiter: { apiKey: env.JUPITER_API_KEY },
        bloxroute: { authHeader: env.BLOXROUTE_AUTH_HEADER },
        titan: { apiKey: env.TITAN_API_KEY },
        dflow: { apiKey: env.DFLOW_API_KEY },
        okx: { apiKey: env.OKX_API_KEY, secretKey: env.OKX_SECRET_KEY, passphrase: env.OKX_PASSPHRASE },
        bedrock: { apiUrl: env.BEDROCK_API_URL, apiKey: env.BEDROCK_API_KEY },
      }
    : { fetch: madeUpAggregators, jupiter: {}, titan: { apiKey: "made-up" } },
);
const request = {
  rpc: live ? new SolanaRpcClient(env.SOLANA_RPC_URL ?? "https://api.mainnet-beta.solana.com") : madeUpChain(),
  epoch: 0,
  nf1,
  escrowSalt: swap.escrowSalt,
  inputMint: WSOL_MINT,
  outputMint: USDC_MINT,
  amount,
  slippageBps: 100,
  requireNoIntermediateEscrowAtas: true,
  verifySettlementTxFit: true,
};

const best = await router.planPrivateSwap({ ...request, provider });
assert.ok(best.testedOutAmount >= best.plan.effectiveMinOut);

// What the spend proof signs. A relayer can change neither the route, nor the minimum output, nor who may cancel.
const vaultOf = (asset) => assetVaultPda(DEFAULT_PROGRAM_ID, 0, deriveAssetId(asset.mint, asset.decimals, asset.attempt)).address;
const escrowAta = (asset, program) => associatedTokenAddress(best.escrowAuthority.address, asset.mint, program).address;
const openCtx = computeTicketOpenCtx({
  epoch: 0,
  suiteId: SUITE_1IN_UNION,
  flags: TKT_FLAGS.REFUND_LEFTOVER,
  nRouter: best.plan.remainingAccounts.length,
  targetSeq: 12,
  swapInAmount: amount,
  relayerFee: 0n,
  minOut: best.plan.effectiveMinOut,
  expirySlot: 500n,
  srcVault: vaultOf(best.srcAsset),
  dstVault: vaultOf(best.dstAsset),
  escrowSrcAta: escrowAta(best.srcAsset, best.srcTokProg),
  escrowDstAta: escrowAta(best.dstAsset, best.dstTokProg),
  recBundle: encodeDefiRecBundle(swap),
  routerProg: best.plan.routerProgramId,
  routerIxHash: best.plan.routerIxHash,
  routerAccsHash: best.plan.routerAccsHash,
  escrowSalt: swap.escrowSalt,
  cancelHash: swap.cancelHash,
});
assert.equal(openCtx.length, 32);

if (!live) {
  // Titan promised more, but its route failed in the test run. Jupiter's works, so it wins and no money was at risk.
  assert.equal(best.quote.provider, "jupiter");
  assert.match(best.candidates.find((c) => c.provider === "titan").error, /./);

  // Your own venue: anything that takes a read-only owner.
  router.registerAdapter(myAmm());
  const own = await router.planPrivateSwap({ ...request, provider: "my-amm" });
  assert.equal(own.quote.provider, "my-amm");
  assert.equal(own.testedOutAmount, 1_500_000n);
}

const asked = best.candidates.map((c) => c.provider).join(", ");
console.log(`[private-swap${live ? " --live" : ""}] OK: asked ${asked}; ${best.quote.provider} delivers ${best.testedOutAmount} USDC units, minimum ${best.plan.effectiveMinOut}`);

// ---------------------------------------------------------------------------
// Only for the offline run
// ---------------------------------------------------------------------------
function myAmm() {
  const program = base58Encode(sha256Slices(utf8("my AMM")));
  return {
    id: "my-amm",
    name: "My AMM",
    capabilities: {
      supportsPlatformFeeBps: false,
      supportsSwapInstructions: true,
      quoteRequiresUserPubkey: false,
      keylessPublicDefault: true,
      feeSide: "output",
      feeAccountStyle: "ata",
      keepsUserAuthorityPrivate: true, // It asks no server, so nobody learns the escrow address.
    },
    isConfigured: () => true,
    quote: async (req) => ({
      provider: "my-amm",
      inputMint: req.inputMint,
      outputMint: req.outputMint,
      inAmount: req.amount,
      outAmount: 1_500_000n,
      minOut: 1_485_000n,
      slippageBps: req.slippageBps,
      priceImpactPct: "0.00",
      routePlan: [],
      contextSlot: null,
      latencyMs: 1,
      rawQuote: {},
    }),
    swapInstructions: async ({ quote, userAuthority }) => {
      const cpi = planArbitraryEscrowCpi({
        audrenProgramId: DEFAULT_PROGRAM_ID,
        epoch: 0,
        nf1,
        escrowSalt: swap.escrowSalt,
        assets: [{ mint: WSOL_MINT, decimals: 9 }, { mint: USDC_MINT, decimals: 6 }],
        targetProgramId: program,
        routerIxData: new Uint8Array([1, 2, 3, 4]),
        remainingAccounts: routeAccounts(userAuthority),
      });
      return {
        venue: "my-amm",
        routerProgramId: cpi.routerProgramId,
        inputMint: quote.inputMint,
        outputMint: quote.outputMint,
        amountIn: quote.inAmount,
        minOut: quote.minOut,
        quotedOutAmount: quote.outAmount,
        effectiveMinOut: quote.minOut,
        priceImpactPct: quote.priceImpactPct,
        routerIxData: cpi.routerIxData,
        remainingAccounts: cpi.remainingAccounts,
        excludedDexes: [],
        setupInstructions: [],
        addressLookupTableAddresses: [],
        intermediateEscrowAtas: [],
        routerIxHash: cpi.routerIxHash,
        routerAccsHash: cpi.routerAccsHash,
      };
    },
  };
}

function routeAccounts(owner) {
  return [
    { pubkey: owner, isSigner: false, isWritable: false },
    { pubkey: associatedTokenAddress(owner, WSOL_MINT).address, isSigner: false, isWritable: true },
    { pubkey: associatedTokenAddress(owner, USDC_MINT).address, isSigner: false, isWritable: true },
  ];
}

async function madeUpAggregators(input, init = {}) {
  const url = new URL(String(input));
  const reply = (body) => new Response(JSON.stringify(body), { status: 200 });
  const route = (programId, owner) => ({ programId, accounts: routeAccounts(owner), data: bytesToBase64(new Uint8Array(8).fill(1)) });
  const pair = { inputMint: WSOL_MINT, outputMint: USDC_MINT };
  if (url.pathname.endsWith("/swap/v1/quote")) {
    return reply({ ...pair, inAmount: String(amount), outAmount: "1510000", otherAmountThreshold: "1494900", routePlan: [] });
  }
  if (url.pathname.endsWith("/swap/v1/swap-instructions")) {
    return reply({ swapInstruction: route(JUPITER_V6_PROGRAM_ID, JSON.parse(init.body).userPublicKey) });
  }
  if (url.pathname.endsWith("/quote/swap")) {
    const instructions = [route(TITAN_ROUTER_PROGRAM_ID, url.searchParams.get("userPublicKey"))];
    return reply({ ...pair, metadata: { ExpectedWinner: "a" }, quotes: { a: { inAmount: String(amount), outAmount: "1530000", steps: [], instructions } } });
  }
  return new Response("not found", { status: 404 });
}

/** A chain with vaults for both tokens, on which Titan's program fails and every other one pays 1.5 USDC. */
function madeUpChain() {
  const account = (owner, data) => ({ owner, data, lamports: 1_000_000_000n, executable: false });
  const wsolId = deriveAssetId(WSOL_MINT, 9);
  const tester = vaultAuthPda(DEFAULT_PROGRAM_ID, 0, wsolId).address;
  const tokens = (mint, held) => {
    const data = new Uint8Array(165);
    data.set(base58Decode(mint), 0);
    data.set(base58Decode(tester), 32);
    new DataView(data.buffer).setBigUint64(64, held, true);
    return data;
  };
  const mint = (decimals) => {
    const data = new Uint8Array(82);
    data.set([decimals, 1], 44);
    return account(SPL_TOKEN_PROGRAM_ID, data);
  };
  const leader = base58Encode(new Uint8Array(32).fill(21));
  const accounts = new Map([
    mockAssetVault(WSOL_MINT),
    mockAssetVault(USDC_MINT),
    [vaultAtaPda(DEFAULT_PROGRAM_ID, 0, wsolId).address, account(SPL_TOKEN_PROGRAM_ID, tokens(WSOL_MINT, 10n ** 12n))],
    [WSOL_MINT, mint(9)],
    [USDC_MINT, mint(6)],
    [leader, account(SYSTEM_PROGRAM_ID, new Uint8Array(0))],
  ]);
  return {
    getAccountInfo: async (key) => accounts.get(key) ?? null,
    getMultipleAccountsRich: async (keys) => keys.map((key) => accounts.get(key) ?? null),
    async call(method, params) {
      if (method === "getSlotLeader") return leader;
      if (method === "getEpochInfo") return { epoch: 1 };
      assert.equal(method, "simulateTransaction");
      const usesTitan = Buffer.from(params[0], "base64").includes(Buffer.from(base58Decode(TITAN_ROUTER_PROGRAM_ID)));
      if (usesTitan) return { value: { err: { InstructionError: [1, { Custom: 1 }] }, accounts: null } };
      const paid = [bytesToBase64(tokens(USDC_MINT, 1_500_000n)), "base64"];
      return { value: { err: null, accounts: [{ owner: SPL_TOKEN_PROGRAM_ID, lamports: 1, executable: false, data: paid }] } };
    },
  };
}
