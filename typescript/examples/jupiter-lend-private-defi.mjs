/**
 * Optional Reference Example (Instruction Planning & 2-Step Sweep):
 * Private Jupiter Lend Earn (`USDC <-> jlUSDC`, `WSOL <-> jlWSOL`).
 *
 * Shows the seed-recoverable **2-Step Disposable Signer** instruction-planning & validation
 * workflow for Jupiter Lend Earn (`jup3YeL…`), whose Anchor IDL declares `#[account(mut)] pub signer`
 * and mints variable shares based on the live exchange rate:
 * 1. `0x04 SpendMasp` unshields exact `amount` USDC from your Private Vault to a deterministic,
 *    seed-derived disposable signer (`deriveDefiBurnerSigner(seed, nonce)`).
 * 2. **Step A (`burner` signs):** Execute strictly validated Jupiter Lend Earn `deposit` instructions
 *    (the SDK rejects any injected `SystemProgram` or `Token.Approve` instructions and verifies
 *    exact Earn discriminator + signer ATAs).
 * 3. **Step B (`burner` signs):** Read the **EXACT live `jlUSDC` ATA balance** via RPC after Step A
 *    confirms, optionally prepend `ixRegisterAssetVault` if the `jlUSDC` Audren vault does not yet
 *    exist on-chain, sweep **100%** of the minted shares via `0x03 DepositMasp`, and close both empty
 *    burner ATAs (`CloseAccount`) so zero shares or ATA rent are ever stranded.
 * 4. Exiting reverses Steps 1–3 (`jlUSDC` -> Jupiter Lend `redeem` -> read exact USDC balance ->
 *    sweep 100% into `0x03 DepositMasp` + `CloseAccount`).
 *
 * Privacy boundary: burner address, Jupiter Lend accounts, token pair, amounts, and timing are
 * public on Solana; the funding shielded note and newly minted Vault output note remain hidden.
 *
 * Modes:
 * - Default (offline instruction-planning & validation for CI): validates live Jupiter Lend IDL
 *   discriminators, strict program/ATA firewall, seed-derived burner, one-time `AssetVault`
 *   registration, exact-balance `0x03 DepositMasp` sweep, and SPL `CloseAccount` construction.
 * - Live Mainnet Earn API planning (zero real funds spent):
 *     node examples/jupiter-lend-private-defi.mjs --live
 *     JUPITER_API_KEY=... node examples/jupiter-lend-private-defi.mjs --live
 */
import assert from "node:assert/strict";
import {
  ASSET_KIND,
  AudrenWallet,
  DEFAULT_PROGRAM_ID,
  JupiterLendPrivateClient,
  SPL_TOKEN_PROGRAM_ID,
  USDC_MINT,
  associatedTokenAddress,
  bytesToBase64,
  deriveAssetId,
  deriveDefiBurnerSigner,
  ixDepositMasp,
  ixRegisterAssetVault,
  sealSelfBackupRandom,
} from "@audren-xyz/sdk";

const liveMode = process.argv.includes("--live");
const masterSeed = new Uint8Array(32).fill(0x61);
const wallet = AudrenWallet.fromSeed(masterSeed);
const burner = deriveDefiBurnerSigner(masterSeed, 0n).publicKey;

function buildSplCloseAccountIx(account, destination, owner) {
  return {
    programId: SPL_TOKEN_PROGRAM_ID,
    keys: [
      { pubkey: account, isSigner: false, isWritable: true },
      { pubkey: destination, isSigner: false, isWritable: true },
      { pubkey: owner, isSigner: true, isWritable: false },
    ],
    data: new Uint8Array([9]), // SPL Token CloseAccount
  };
}

function buildStepBSweepIxs({ mint, emptyInputMint, observedExactBalance, registerVaultIfMissing, rentDest }) {
  const ixs = [];
  if (registerVaultIfMissing) {
    ixs.push(
      ixRegisterAssetVault({
        programId: DEFAULT_PROGRAM_ID,
        payerOrAuth: burner,
        epoch: 0,
        assetKind: ASSET_KIND.SPL_TOKEN,
        mint,
        tokenProg: SPL_TOKEN_PROGRAM_ID,
      }),
    );
  }
  const assetId = deriveAssetId(mint);
  const sb = sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, observedExactBalance, assetId);
  const outAta = associatedTokenAddress(burner, mint, SPL_TOKEN_PROGRAM_ID).address;
  ixs.push(
    ixDepositMasp({
      programId: DEFAULT_PROGRAM_ID,
      depositor: burner,
      epoch: 0,
      assetKind: ASSET_KIND.SPL_TOKEN,
      mint,
      tokenProg: SPL_TOKEN_PROGRAM_ID,
      userAta: outAta,
      grossAmount: observedExactBalance,
      ownerPk: wallet.ownerPk,
      rho: sb.rho,
      leafPageId: 0,
      sb55: { viewTag: sb.viewTag, backup55: sb.backup55, memoPageId: 0 },
    }),
  );
  // Safe to close BOTH burner ATAs once 100% of the output balance is swept into 0x03 DepositMasp and the input ATA is empty.
  ixs.push(buildSplCloseAccountIx(outAta, rentDest, burner));
  if (emptyInputMint && emptyInputMint !== mint) {
    const inAta = associatedTokenAddress(burner, emptyInputMint, SPL_TOKEN_PROGRAM_ID).address;
    ixs.push(buildSplCloseAccountIx(inAta, rentDest, burner));
  }
  return ixs;
}

if (liveMode) {
  const client = new JupiterLendPrivateClient(DEFAULT_PROGRAM_ID, {
    apiKey: process.env.JUPITER_API_KEY,
    apiUrl: process.env.JUPITER_LEND_API_URL,
  });
  const tokens = await client.fetchEarnTokens({ timeoutMs: 20_000 });
  const jlUsdc = tokens.find((t) => t.assetMint === USDC_MINT) ?? {
    symbol: "jlUSDC",
    shareMint: JupiterLendPrivateClient.JL_USDC_SHARE_MINT,
    assetMint: USDC_MINT,
  };
  const depPlan = await client.fetchPrivateEarnDeposit({
    assetMint: USDC_MINT,
    shareMint: jlUsdc.shareMint,
    amount: 1_000_000n,
    minSharesOut: 900_000n,
    ephemeralSigner: burner,
    timeoutMs: 20_000,
  });
  // Planning fixture (live mode does not submit Step A on-chain; real execution reads exact live ATA balance via RPC after Step A confirms)
  const enterStepB = buildStepBSweepIxs({
    mint: jlUsdc.shareMint,
    emptyInputMint: USDC_MINT,
    observedExactBalance: 942_310n,
    registerVaultIfMissing: true,
    rentDest: burner,
  });
  if (!process.env.JUPITER_API_KEY) await new Promise((r) => setTimeout(r, 1_500));
  const redPlan = await client.fetchPrivateEarnRedeem({
    assetMint: USDC_MINT,
    shareMint: jlUsdc.shareMint,
    shares: 942_310n,
    minAssetOut: 990_000n,
    ephemeralSigner: burner,
    timeoutMs: 20_000,
  });
  const exitStepB = buildStepBSweepIxs({
    mint: USDC_MINT,
    emptyInputMint: jlUsdc.shareMint,
    observedExactBalance: 1_002_150n,
    registerVaultIfMissing: false,
    rentDest: burner,
  });
  assert.ok(depPlan.instructions.length >= 1 && redPlan.instructions.length >= 1);
  console.log(
    `[jupiter-lend-private-defi --live] OK (planning & validation) — markets=${tokens.length} shareMint=${jlUsdc.shareMint} enterStepA=${depPlan.instructions.length}ix enterStepB=${enterStepB.length}ix(regVault+0x03+2xClose) exitStepA=${redPlan.instructions.length}ix exitStepB=${exitStepB.length}ix(0x03+2xClose)`,
  );
  process.exit(0);
}

// Offline deterministic instruction-planning & validation mode (runs in CI with zero API keys or network calls):
const usdcAta = associatedTokenAddress(burner, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address;
const jlUsdcAta = associatedTokenAddress(burner, JupiterLendPrivateClient.JL_USDC_SHARE_MINT, SPL_TOKEN_PROGRAM_ID).address;

const offlineFetch = async (input, init = {}) => {
  const url = String(input);
  if (url.endsWith("/earn/tokens")) {
    return new Response(
      JSON.stringify([
        {
          symbol: "jlUSDC",
          name: "jupiter lend USDC",
          address: JupiterLendPrivateClient.JL_USDC_SHARE_MINT,
          assetAddress: USDC_MINT,
          decimals: 6,
        },
      ]),
      { status: 200 },
    );
  }
  const body = JSON.parse(String(init.body));
  const isDeposit = url.endsWith("/deposit-instructions");
  const disc = isDeposit ? JupiterLendPrivateClient.EARN_DEPOSIT_DISC : JupiterLendPrivateClient.EARN_REDEEM_DISC;
  const ixBytes = new Uint8Array(16);
  ixBytes.set(disc, 0);
  new DataView(ixBytes.buffer).setBigUint64(8, BigInt(body.amount ?? body.shares), true);
  return new Response(
    JSON.stringify({
      instructions: [
        {
          programId: JupiterLendPrivateClient.EARN_PROGRAM_ID,
          accounts: [
            { pubkey: body.signer, isSigner: true, isWritable: true },
            { pubkey: isDeposit ? usdcAta : jlUsdcAta, isSigner: false, isWritable: true },
            { pubkey: isDeposit ? jlUsdcAta : usdcAta, isSigner: false, isWritable: true },
            { pubkey: USDC_MINT, isSigner: false, isWritable: false },
          ],
          data: bytesToBase64(ixBytes),
        },
      ],
    }),
    { status: 200 },
  );
};

const client = new JupiterLendPrivateClient(DEFAULT_PROGRAM_ID, { fetch: offlineFetch });
const tokens = await client.fetchEarnTokens();
assert.equal(tokens[0].shareMint, JupiterLendPrivateClient.JL_USDC_SHARE_MINT);

// Enter: Step A (Jupiter Lend Earn deposit) + Step B (register jlUSDC vault if missing + 0x03 sweep of exact balance + CloseAccount)
const enterPlan = await client.fetchPrivateEarnDeposit({
  assetMint: USDC_MINT,
  shareMint: JupiterLendPrivateClient.JL_USDC_SHARE_MINT,
  amount: 25_000_000n,
  minSharesOut: 24_500_000n,
  ephemeralSigner: burner,
});
const observedMintedShares = 24_876_543n; // synthetic offline fixture representing exact post-Step-A ATA balance read from RPC
const enterStepB = buildStepBSweepIxs({
  mint: JupiterLendPrivateClient.JL_USDC_SHARE_MINT,
  emptyInputMint: USDC_MINT,
  observedExactBalance: observedMintedShares,
  registerVaultIfMissing: true,
  rentDest: burner,
});
assert.equal(enterPlan.executionLane, "ephemeral-signer");
assert.equal(enterPlan.expectedMinOutMetadata, 24_500_000n);
assert.equal(enterStepB.length, 4); // ixRegisterAssetVault + ixDepositMasp + CloseAccount(jlUSDC) + CloseAccount(USDC)
assert.equal(enterStepB[1].data[0], 0x03);

// Exit: Step A (Jupiter Lend Earn redeem) + Step B (0x03 sweep of exact returned USDC + CloseAccount x2)
const exitPlan = await client.fetchPrivateEarnRedeem({
  assetMint: USDC_MINT,
  shareMint: JupiterLendPrivateClient.JL_USDC_SHARE_MINT,
  shares: observedMintedShares,
  minAssetOut: 25_000_000n,
  ephemeralSigner: burner,
});
const observedReturnedUsdc = 25_142_880n;
const exitStepB = buildStepBSweepIxs({
  mint: USDC_MINT,
  emptyInputMint: JupiterLendPrivateClient.JL_USDC_SHARE_MINT,
  observedExactBalance: observedReturnedUsdc,
  registerVaultIfMissing: false,
  rentDest: burner,
});
assert.equal(exitPlan.executionLane, "ephemeral-signer");
assert.equal(exitStepB.length, 3); // ixDepositMasp + CloseAccount(USDC) + CloseAccount(jlUSDC)
assert.equal(exitStepB[0].data[0], 0x03);

console.log(
  `[jupiter-lend-private-defi] OK (instruction-planning & 2-step sweep) — earnProgram=${JupiterLendPrivateClient.EARN_PROGRAM_ID} shareMint=${JupiterLendPrivateClient.JL_USDC_SHARE_MINT} enterStepA=${enterPlan.instructions.length}ix enterStepB=${enterStepB.length}ix exitStepA=${exitPlan.instructions.length}ix exitStepB=${exitStepB.length}ix seedBurner=${burner}`,
);
