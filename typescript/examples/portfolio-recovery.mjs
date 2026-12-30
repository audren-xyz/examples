/**
 * Everything a user owns, from the 32-byte seed and any Solana RPC: vault balances, open Cards, claim links, open swaps and
 * the registered receiving keys. No gateway, indexer or local storage. In your app, pass `new SolanaRpcClient(url)` instead
 * of the RPC made up here.
 */
import assert from "node:assert/strict";
import {
  ASSET_KIND,
  AudrenWallet,
  CARD_ACCOUNT_SIZE,
  DEFAULT_PROGRAM_ID,
  DEFI_TICKET_SIZE,
  MEMO_FLAG,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  USDC_MINT,
  assetVaultPda,
  cardAtaPda,
  createEd25519Signer,
  createSenderBearerClaimLink,
  deriveAssetId,
  deriveDefiEphemeralRandom,
  deriveNativeSolAssetId,
  digestToBytes,
  directoryText,
  hashNullifier,
  recoverWalletPortfolio,
  sealBearerFundingMemo,
  sealSelfBackupRandom,
  ticketCancelHash,
  utf8,
  verifyCardReclaimSig,
} from "@audren-xyz/sdk";
import {
  buildMockLedgerAccounts,
  mockAssetVault,
  mockCardAccount,
  mockDefiTicket,
  mockStealthDir,
} from "../../../audren/packages/sdk/test/mock-ledger.mjs";

const masterSeed = new Uint8Array(32).fill(0x71);
const alice = AudrenWallet.fromSeed(masterSeed);
const owner = createEd25519Signer(new Uint8Array(32).fill(0x2a));
const usdc = { mint: USDC_MINT, decimals: 6 };
const usdcId = deriveAssetId(usdc.mint, usdc.decimals);
const solId = deriveNativeSolAssetId();

// What Alice did before she lost her phone:
// - deposited 0.5 SOL and 5 USDC, and started a swap of the 5 USDC that nobody settled before it expired,
const sol = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 500_000_000n, solId);
const swapped = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 5_000_000n, usdcId);
const nf = digestToBytes(hashNullifier(alice.nk, swapped.rho, 1));
const ticket = mockDefiTicket({
  nf,
  srcVault: assetVaultPda(DEFAULT_PROGRAM_ID, 0, usdcId).address,
  dstVault: assetVaultPda(DEFAULT_PROGRAM_ID, 0, solId).address,
  keys: deriveDefiEphemeralRandom(alice.spendSk, alice.defiViewKey),
  amount: 5_000_000n,
  minOut: 20_000_000n,
  expirySlot: 900n,
});
// - funded a claim link with 1.5 USDC that nobody claimed yet,
const link = createSenderBearerClaimLink(masterSeed, 0, usdc, { cluster: "mainnet-beta", epoch: 0 });
const funded = sealBearerFundingMemo(link.wallet, 1_500_000n, usdcId);
// - opened a Card with 2 USDC and paid with it five times,
const card = alice.deriveSpendingCard({
  cluster: "mainnet-beta",
  assetKind: ASSET_KIND.SPL_TOKEN,
  mintKey: USDC_MINT,
  reclaimDest: owner.publicKey,
  inactivitySlots: 432_000n,
});
const cardAccount = mockCardAccount(card, { nextTap: 5 });
const cardTokens = new Uint8Array(165);
new DataView(cardTokens.buffer).setBigUint64(64, 2_000_000n, true);
// - and registered her receiving keys, so that others can pay her Solana address.
//   Her Solana wallet signed them, so nobody can put other keys under her name.
const keys = { owner: owner.publicKey, ownerPk: alice.ownerPk, xwingPk: alice.xwingPk, cluster: "mainnet-beta" };
const directory = mockStealthDir({ ...keys, signature: owner.sign(utf8(directoryText(keys))) });

const { accounts } = buildMockLedgerAccounts({
  leaves: [sol.cm, swapped.cm, funded.cm],
  nullifiers: [nf],
  memos: [
    { globalPos: 0, flags: MEMO_FLAG.DEPOSIT_SB, viewTag: sol.viewTag, payload: sol.backup55 },
    { globalPos: 1, flags: MEMO_FLAG.DEPOSIT_SB, viewTag: swapped.viewTag, payload: swapped.backup55 },
    { globalPos: 2, flags: MEMO_FLAG.CONTACT_CH, viewTag: funded.viewTag, payload: funded.backup55 },
  ],
});
for (const [address, account] of [
  mockAssetVault(SYSTEM_PROGRAM_ID),
  mockAssetVault(USDC_MINT),
  directory,
  [card.address, cardAccount],
  [cardAtaPda(DEFAULT_PROGRAM_ID, card.address).address, { data: cardTokens, owner: SPL_TOKEN_PROGRAM_ID, lamports: 2_039_280n }],
  [ticket.pubkey, ticket],
]) {
  accounts.set(address, account);
}
const rpc = {
  getSlot: async () => 901,
  getMinimumBalanceForRentExemption: async () => 3_006_720n,
  getAccountInfo: async (key) => accounts.get(key) ?? null,
  getMultipleAccountsRich: async (keys) => keys.map((key) => accounts.get(key) ?? null),
  getProgramAccounts: async (_program, { filters }) => {
    const size = filters.find((f) => typeof f?.dataSize === "number").dataSize;
    return size === CARD_ACCOUNT_SIZE ? [cardAccount] : size === DEFI_TICKET_SIZE ? [ticket] : [];
  },
};

const found = await recoverWalletPortfolio(masterSeed, rpc, { cluster: "mainnet-beta", ownerPubkey: owner.publicKey });

assert.deepEqual(found.vault.balancesByAsset.map((b) => b.totalAtomic), [500_000_000n]);

const [openCard] = found.cards.active;
assert.equal(openCard.address, card.address);
assert.equal(openCard.balance, 2_000_000n);
assert.equal(openCard.remainingTaps, 1_019);
// The seed alone signs the reclaim, which can pay only the address the Card was opened with.
assert.equal(
  verifyCardReclaimSig({
    cardId: openCard.cardId,
    configHash: card.configHash,
    expectedRecoveryRoot: openCard.recoveryRoot,
    reclaimDest: owner.publicKey,
    sig: openCard.signColdReclaim(),
  }),
  true,
);

assert.deepEqual(found.claimLinks.claimable.map((l) => l.link), [link.link]);
// The swap expired, so anybody can send the 5 USDC back. Its owner could do that at any time, with a key from the seed.
const [openSwap] = found.openDefiEscrows;
assert.equal(openSwap.isExpired, true);
assert.deepEqual(ticketCancelHash(alice.ticketCancelKey(openSwap.ticket)), openSwap.ticket.cancelHash);

assert.equal(found.stealthDir?.status, "matched");
assert.deepEqual(found.warnings, []);

console.log("[portfolio-recovery] OK: 0.5 SOL, a Card with 2 USDC, a claim link, an expired swap and the receiving keys found from the seed");
