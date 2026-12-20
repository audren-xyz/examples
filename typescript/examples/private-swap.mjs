/**
 * Multi-Aggregator Private Swap Example (Zero Lock-In).
 *
 * Demonstrates picking ANY Solana DEX aggregator — **Jupiter**, **bloXroute (Blox)**,
 * **Titan**, **DFlow**, **OKX**, **Bedrock**, `'auto'` parallel best-price racing, or your
 * own **custom adapter** — and binding its CPI instruction straight into Audren's isolated
 * one-time escrow (`0x0D OpenDefiEscrow` -> `0x0E SettleDefiEscrow`, ~1.33M CU free).
 *
 * Modes:
 * - Default (offline, deterministic for CI): exercises all 6 built-in adapters (including
 *   WebCrypto HMAC-SHA256 signing for OKX, compact instruction normalization for Titan,
 *   and u64 precision preservation for bloXroute), `'auto'` racing, and a custom adapter.
 * - Live Mainnet quotes & instructions (zero real funds spent):
 *     node examples/private-swap.mjs --live --venue=auto
 *     node examples/private-swap.mjs --live --venue=jupiter
 *     node examples/private-swap.mjs --live --venue=blox
 *     TITAN_API_KEY=... node examples/private-swap.mjs --live --venue=titan
 *     DFLOW_API_KEY=... node examples/private-swap.mjs --live --venue=dflow
 *     OKX_API_KEY=... OKX_SECRET_KEY=... OKX_PASSPHRASE=... node examples/private-swap.mjs --live --venue=okx
 */
import assert from "node:assert/strict";
import {
  AGGREGATOR_ROUTER_PROGRAMS,
  AudrenSwapRouter,
  AudrenWallet,
  BEDROCK_ROUTER_PROGRAM_ID,
  BLOXROUTE_ROUTER_PROGRAM_ID,
  DEFAULT_PROGRAM_ID,
  DFLOW_ROUTER_PROGRAM_ID,
  JUPITER_V6_PROGRAM_ID,
  OKX_ROUTER_V2_PROGRAM_ID,
  SPL_TOKEN_PROGRAM_ID,
  SUPPORTED_AGGREGATORS,
  SUITE_1IN_UNION,
  TITAN_ROUTER_PROGRAM_ID,
  TKT_FLAGS,
  USDC_MINT,
  WSOL_MINT,
  assetVaultPda,
  associatedTokenAddress,
  base58Encode,
  bytesToBase64,
  computeTicketOpenCtx,
  defiTicketPda,
  deriveAssetId,
  deriveDefiEphemeralRandom,
  encodeDefiRecBundle,
  normalizeAggregatorId,
  planArbitraryEscrowCpi,
  sha256Slices,
} from "@audren-xyz/sdk";

const args = process.argv.slice(2);
const liveMode = args.includes("--live");
const venueFlag = args.find((a) => a.startsWith("--venue="))?.slice("--venue=".length) ?? "auto";

const wallet = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x41));
const nf1 = sha256Slices(new TextEncoder().encode("audren-private-swap-nf1"));
const srcAssetId = deriveAssetId(WSOL_MINT);
const dstAssetId = deriveAssetId(USDC_MINT);
const recBundle = encodeDefiRecBundle(deriveDefiEphemeralRandom(wallet.spendSk, wallet.defiViewKey));

function bindEscrowTicketCtx(escrowAddr, plan) {
  const escSrcAta = associatedTokenAddress(escrowAddr, WSOL_MINT, SPL_TOKEN_PROGRAM_ID).address;
  const escDstAta = associatedTokenAddress(escrowAddr, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address;
  return computeTicketOpenCtx({
    programId: DEFAULT_PROGRAM_ID,
    epoch: 0,
    suiteId: SUITE_1IN_UNION,
    flags: TKT_FLAGS.REFUND_LEFTOVER,
    nRouter: plan.remainingAccounts.length,
    targetSeq: 12,
    swapInAmount: plan.amountIn,
    relayerFee: 0n,
    minOut: plan.effectiveMinOut,
    expirySlot: 500n,
    srcVault: assetVaultPda(DEFAULT_PROGRAM_ID, 0, srcAssetId).address,
    dstVault: assetVaultPda(DEFAULT_PROGRAM_ID, 0, dstAssetId).address,
    escrowSrcAta: escSrcAta,
    escrowDstAta: escDstAta,
    recBundle,
    routerProg: plan.routerProgramId,
    routerIxHash: plan.routerIxHash,
    routerAccsHash: plan.routerAccsHash,
  });
}

if (liveMode) {
  const router = new AudrenSwapRouter(DEFAULT_PROGRAM_ID, {
    jupiter: { apiKey: process.env.JUPITER_API_KEY, apiUrl: process.env.JUPITER_API_URL },
    bloxroute: {
      authHeader: process.env.BLOXROUTE_AUTH_HEADER,
      apiUrl: process.env.BLOXROUTE_API_URL,
      usePublicTestingEndpoint: !process.env.BLOXROUTE_AUTH_HEADER && !process.env.BLOXROUTE_API_URL,
    },
    titan: { apiKey: process.env.TITAN_API_KEY, apiUrl: process.env.TITAN_API_URL },
    dflow: { apiKey: process.env.DFLOW_API_KEY, apiUrl: process.env.DFLOW_API_URL },
    okx: {
      apiKey: process.env.OKX_API_KEY,
      secretKey: process.env.OKX_SECRET_KEY,
      passphrase: process.env.OKX_PASSPHRASE,
      apiUrl: process.env.OKX_API_URL,
    },
    bedrock: { apiUrl: process.env.BEDROCK_API_URL, apiKey: process.env.BEDROCK_API_KEY },
  });

  const configured = router.listProviders().filter((p) => p.configured).map((p) => p.id);
  const res = await router.planPrivateSwap({
    epoch: 0,
    nf1,
    provider: venueFlag,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: 10_000_000n, // 0.01 WSOL
    slippageBps: 100,
    inputTokenProgram: SPL_TOKEN_PROGRAM_ID,
    outputTokenProgram: SPL_TOKEN_PROGRAM_ID,
    requireNoIntermediateEscrowAtas: true,
    verifySettlementTxFit: true,
  });
  const ctx = bindEscrowTicketCtx(res.escrowAuthority.address, res.plan);
  assert.equal(ctx.length, 32);
  console.log(
    `[private-swap --live] OK — configured=[${configured.join(", ")}] selected=${res.quote.provider} router=${res.plan.routerProgramId} out=${res.quote.outAmount} minOut=${res.plan.effectiveMinOut} accs=${res.plan.remainingAccounts.length} escrow=${res.escrowAuthority.address}`,
  );
  process.exit(0);
}

// Offline deterministic parity mode (runs in CI with zero API keys or RPC calls):
const MOCK_DATA = bytesToBase64(new Uint8Array([0xe5, 0x17, 0xcb, 0x97, 0x7a, 0xe3, 0xad, 0x2a]));
function mockIx(programId, escrowAddr) {
  return {
    programId,
    accounts: [
      { pubkey: escrowAddr, isSigner: true, isWritable: false },
      { pubkey: associatedTokenAddress(escrowAddr, WSOL_MINT, SPL_TOKEN_PROGRAM_ID).address, isSigner: false, isWritable: true },
      { pubkey: associatedTokenAddress(escrowAddr, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address, isSigner: false, isWritable: true },
    ],
    data: MOCK_DATA,
  };
}

const offlineFetch = async (input, init = {}) => {
  const url = String(input);
  if (url.includes("/swap/v1/quote")) {
    return new Response(
      JSON.stringify({
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        inAmount: "100000000",
        outAmount: "15100000",
        otherAmountThreshold: "14949000",
        routePlan: [{ swapInfo: { label: "Orca Whirlpool" }, percent: 100 }],
      }),
      { status: 200 },
    );
  }
  if (url.includes("/swap/v1/swap-instructions")) {
    const body = JSON.parse(String(init.body));
    return new Response(JSON.stringify({ swapInstruction: mockIx(JUPITER_V6_PROGRAM_ID, body.userPublicKey) }), { status: 200 });
  }
  if (url.includes("blox.ag/v1/swap-instructions")) {
    const payer = new URL(url).searchParams.get("payer");
    return new Response(
      JSON.stringify({
        inputMint: WSOL_MINT,
        inputAmount: 100000000,
        outputMint: USDC_MINT,
        outputAmount: 15220000,
        outputAmountMin: 15067800,
        routeSteps: [{ platform: "OrcaWhirlpool" }],
        setupInstructions: [],
        swapInstruction: mockIx(BLOXROUTE_ROUTER_PROGRAM_ID, payer),
      }),
      { status: 200 },
    );
  }
  if (url.includes("titan.exchange/api/v1/quote/swap")) {
    const esc = new URL(url).searchParams.get("userPublicKey");
    return new Response(
      JSON.stringify({
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        metadata: { ExpectedWinner: "titan_v1" },
        quotes: {
          titan_v1: {
            inAmount: "100000000",
            outAmount: "15350000",
            steps: [{ label: "Raydium CLMM" }],
            instructions: [mockIx(TITAN_ROUTER_PROGRAM_ID, esc)],
          },
        },
      }),
      { status: 200 },
    );
  }
  if (url.includes("dflow.net/quote")) {
    return new Response(
      JSON.stringify({
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        inAmount: "100000000",
        outAmount: "15180000",
        minOutAmount: "15028200",
        routePlan: [{ venue: "Orca" }],
      }),
      { status: 200 },
    );
  }
  if (url.includes("dflow.net/swap-instructions")) {
    const body = JSON.parse(String(init.body));
    return new Response(JSON.stringify({ swapInstruction: mockIx(DFLOW_ROUTER_PROGRAM_ID, body.userPublicKey) }), { status: 200 });
  }
  if (url.includes("web3.okx.com/api/v6/dex/aggregator/swap-instruction")) {
    const esc = new URL(url).searchParams.get("userWalletAddress");
    return new Response(
      JSON.stringify({
        code: "0",
        data: [
          {
            routerResult: {
              fromTokenAmount: "100000000",
              toTokenAmount: "15290000",
              fromToken: { tokenContractAddress: WSOL_MINT },
              toToken: { tokenContractAddress: USDC_MINT },
              dexRouterList: [{ dexProtocol: [{ dexName: "Raydium", percent: "100" }] }],
            },
            instructionLists: [mockIx(OKX_ROUTER_V2_PROGRAM_ID, esc)],
            addressLookupTableAccount: [],
          },
        ],
      }),
      { status: 200 },
    );
  }
  if (url.includes("bedrock.example/quote")) {
    return new Response(
      JSON.stringify({
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        inAmount: "100000000",
        outAmount: "15090000",
        otherAmountThreshold: "14939100",
      }),
      { status: 200 },
    );
  }
  if (url.includes("bedrock.example/swap-instructions")) {
    const body = JSON.parse(String(init.body));
    return new Response(JSON.stringify({ swapInstruction: mockIx(BEDROCK_ROUTER_PROGRAM_ID, body.userPublicKey) }), { status: 200 });
  }
  return new Response("not found", { status: 404 });
};

const router = new AudrenSwapRouter(DEFAULT_PROGRAM_ID, {
  fetch: offlineFetch,
  jupiter: {},
  bloxroute: { usePublicTestingEndpoint: true },
  titan: { apiKey: "offline-demo-key" },
  dflow: { apiKey: "offline-demo-key" },
  okx: { apiKey: "k", secretKey: "s", passphrase: "p" },
  bedrock: { apiUrl: "https://bedrock.example", apiKey: "offline-demo-key" },
});

// 1. Verify every single one of the 6 aggregators compiles a valid escrow CPI plan & domain_ctx
for (const venue of ["jupiter", "blox", "titan", "dflow", "okx", "bedrock"]) {
  const res = await router.planPrivateSwap({
    epoch: 0,
    nf1,
    provider: venue,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: 100_000_000n,
    slippageBps: 100,
    requireNoIntermediateEscrowAtas: true,
    verifySettlementTxFit: true,
  });
  const canonical = normalizeAggregatorId(venue);
  assert.ok(AGGREGATOR_ROUTER_PROGRAMS[canonical].includes(res.plan.routerProgramId));
  const ctx = bindEscrowTicketCtx(res.escrowAuthority.address, res.plan);
  assert.equal(ctx.length, 32);
}

// 2. Verify 'auto' parallel best-price race picks the highest quote across all 6 configured venues
const autoRace = await router.planPrivateSwap({
  epoch: 0,
  nf1,
  provider: "auto",
  inputMint: WSOL_MINT,
  outputMint: USDC_MINT,
  amount: 100_000_000n,
  slippageBps: 100,
  requireNoIntermediateEscrowAtas: true,
  verifySettlementTxFit: true,
});
assert.equal(autoRace.quote.provider, "titan");
assert.equal(autoRace.candidates.length, 6);

// 3. Zero lock-in: plug in ANY custom router / direct AMM adapter via registerAdapter()
const customAmmProg = base58Encode(sha256Slices(new TextEncoder().encode("audren-custom-amm-example")));
router.registerAdapter({
  id: "custom-amm",
  name: "Custom Direct AMM",
  capabilities: {
    supportsPlatformFeeBps: false,
    supportsSwapInstructions: true,
    quoteRequiresUserPubkey: false,
    keylessPublicDefault: true,
    feeSide: "output",
    feeAccountStyle: "ata",
  },
  isConfigured: () => true,
  async quote(req) {
    return {
      provider: "custom-amm",
      inputMint: req.inputMint,
      outputMint: req.outputMint,
      inAmount: req.amount,
      outAmount: 15_500_000n,
      minOut: 15_345_000n,
      slippageBps: req.slippageBps,
      priceImpactPct: "0.00",
      routePlan: [{ swapInfo: { label: "CustomAMM", inputMint: req.inputMint, outputMint: req.outputMint, inAmount: req.amount.toString(), outAmount: "15500000" } }],
      contextSlot: null,
      latencyMs: 1,
      rawQuote: {},
    };
  },
  async swapInstructions(req) {
    const cpi = planArbitraryEscrowCpi({
      audrenProgramId: DEFAULT_PROGRAM_ID,
      epoch: 0,
      nf1,
      targetProgramId: customAmmProg,
      routerIxData: new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd]),
      remainingAccounts: [
        { pubkey: req.userAuthority, isSigner: false, isWritable: false },
        { pubkey: associatedTokenAddress(req.userAuthority, WSOL_MINT, SPL_TOKEN_PROGRAM_ID).address, isSigner: false, isWritable: true },
        { pubkey: associatedTokenAddress(req.userAuthority, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address, isSigner: false, isWritable: true },
      ],
    });
    return {
      venue: "custom-amm",
      routerProgramId: cpi.routerProgramId,
      inputMint: req.quote.inputMint,
      outputMint: req.quote.outputMint,
      amountIn: req.quote.inAmount,
      minOut: req.quote.minOut,
      quotedOutAmount: req.quote.outAmount,
      effectiveMinOut: req.quote.minOut,
      priceImpactPct: "0.00",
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
});
const customRes = await router.planPrivateSwap({
  epoch: 0,
  nf1,
  provider: "custom-amm",
  inputMint: WSOL_MINT,
  outputMint: USDC_MINT,
  amount: 100_000_000n,
  slippageBps: 100,
});
assert.equal(customRes.plan.routerProgramId, customAmmProg);

const ticket = defiTicketPda(DEFAULT_PROGRAM_ID, 0, nf1);
assert.equal(SUPPORTED_AGGREGATORS.length, 6);
console.log(
  `[private-swap] OK — all 6 aggregators (${SUPPORTED_AGGREGATORS.join(", ")}) + auto race (winner=${autoRace.quote.provider}) + custom-amm verified, ephemeralEscrow=${autoRace.escrowAuthority.address}, heavyDefiTicket=${ticket.address}`,
);
