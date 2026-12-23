/**
 * One-Call Seed-Only Portfolio Recovery (`recoverWalletPortfolio`).
 *
 * Recovers EVERYTHING a user owns on Audren from ONLY a 32-byte `masterSeed` + any standard Solana RPC
 * (ZERO Gateway required, ZERO off-chain indexer, ZERO localStorage):
 *   1. Verified Shielded Vault notes, grouped per-asset balances & incoming Contact Channels
 *   2. Active Spending Cards across assets, custom `inactivitySlots`, and custom `reclaimDest`s within the scanned nonce window (`0..63` by default, paginated via `startCardNonce`)
 *      (matched by hashing seed-derived card ids, balances read in one batch, and the cold reclaim signed without rebuilding a card's signing tree)
 *   3. Deterministic outbound Bearer Claim Links (`audb1…`, claimable & claimed + `nextUnusedIndex`, funded via bearer-key `SelfBackup` memos)
 *   4. Open or expired 2-TX Private DeFi Escrow Tickets (`AUDRTKT1`) matched 100% locally via `gPA` (zero spent nullifiers sent to RPC!)
 *   5. Registered short `aud1…` address (`StealthDir`, verified against this Vault's `ownerPk`)
 *
 * Also demonstrates optional Gateway page loading (`syncLedgerFromGateway(..., { rpc })`). Leaf pages are verified
 * against the `MaspPool` roots, nullifier pages against touched `ImtShard` roots, and authenticated memo/mail history
 * prefixes against the `PoolConfig` rolling SHA-256 chain heads returned by your own RPC; mutable active pages and
 * uncovered records are fetched from your RPC and checked for structure and completeness. Gateway-only reads without
 * independent RPC anchors are self-consistency checks only.
 */
import assert from "node:assert/strict";
import {
  ACTIVE_SLOTS,
  ASSET_KIND,
  ASSET_VAULT_SIZE,
  AudrenWallet,
  CARD_ACCOUNT_SIZE,
  CARD_TOMBSTONE_SIZE,
  COMPACT_MEMO_ENTRY,
  COMPACT_MEMO_HDR,
  COMPACT_MEMO_PAGE_SIZE,
  CT_PAGE_HDR,
  CT_PAGE_SIZE,
  DEFAULT_PROGRAM_ID,
  DEFI_TICKET_SIZE,
  FOREST_SUBTREES,
  KEM_MODE_XWING,
  LEAF_PAGE_HDR,
  LEAF_PAGE_SIZE,
  MAGIC,
  MASP_ACT_BP_OFF,
  MASP_POOL_SIZE,
  MASP_ROOTS_OFF,
  MEMO_FLAG,
  NF_PAGE_HDR,
  NF_PAGE_SIZE,
  POOL_CONFIG_SIZE,
  RedundantForestClient,
  SPL_TOKEN_PROGRAM_ID,
  STEALTH_DIR_HDR,
  STEALTH_DIR_SIZE,
  USDC_MINT,
  assetVaultPda,
  base58Encode,
  bytesToBase64,
  cardAtaPda,
  cardPda,
  computeCardConfigHash,
  createSenderBearerClaimLink,
  defiTicketPda,
  deriveAssetId,
  digestToBytes,
  findNextUnusedCardNonce,
  hashNullifier,
  leafPagePda,
  maspPoolPda,
  memoPagePda,
  nfPagePda,
  ctPagePda,
  poolConfigPda,
  pubkeyBytes,
  recoverWalletPortfolio,
  sealBearerFundingMemo,
  sealSelfBackupRandom,
  stealthDirPda,
  syncLedgerFromGateway,
  verifyCardReclaimSig,
  utf8,
} from "@audren-xyz/sdk";

const masterSeed = new Uint8Array(32).fill(0x71);
const alice = AudrenWallet.fromSeed(masterSeed);
const ownerPubkey = base58Encode(new Uint8Array(32).fill(0x2a)); // deterministic synthetic owner pubkey (offline fixture)
const coldReclaimDest = "3uWi9x2SRpmjztkpkr2WWeBoVq3exjXG2YfDWLvm8KsQ"; // nonzero synthetic cold reclaim ATA/owner
const jupMint = "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN";

const solAsset = deriveAssetId(new Uint8Array(32));
const jupAsset = deriveAssetId(jupMint);
const usdcAsset = deriveAssetId(USDC_MINT);

// Build synthetic on-chain state representing a real multi-asset user:
// - Vault: 0.5 SOL unspent + 5 JUP spent into an expired 2-TX DeFi swap escrow
// - Claim Link #0: 1.5 JUP still unclaimed
// - Spending Cards: SOL Card #0 closed (tombstone) + JUP Card #1 active (2.0 JUP, 1,019 taps left)
const noteSol = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 500_000_000n, solAsset);
const noteJupSpent = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 5_000_000n, jupAsset);
const link0 = createSenderBearerClaimLink(masterSeed, 0, jupMint, { cluster: "mainnet-beta", epoch: 0 });
const linkMemo0 = sealBearerFundingMemo(link0.wallet, 1_500_000n, jupAsset);

const leaves = [noteSol.cm, noteJupSpent.cm, linkMemo0.cm];
const forest = new RedundantForestClient();
const lp = new Uint8Array(LEAF_PAGE_SIZE);
lp.set(utf8(MAGIC.LEAF), 0);
new DataView(lp.buffer).setUint16(16, leaves.length, true);
for (let i = 0; i < leaves.length; i++) {
  forest.append(leaves[i]);
  lp.set(digestToBytes(leaves[i]), LEAF_PAGE_HDR + i * 32);
}

const nfJupSpent = digestToBytes(hashNullifier(alice.nk, noteJupSpent.rho, 1));
const nfp = new Uint8Array(NF_PAGE_SIZE);
nfp.set(utf8(MAGIC.NF_PAGE), 0);
new DataView(nfp.buffer).setUint16(16, 1, true);
nfp.set(nfJupSpent, NF_PAGE_HDR);

const mp = new Uint8Array(COMPACT_MEMO_PAGE_SIZE);
mp.set(utf8(MAGIC.CMP), 0);
const mdv = new DataView(mp.buffer);
const memoRows = [
  { pos: 0, flags: MEMO_FLAG.DEPOSIT_SB, vt: noteSol.viewTag, payload: noteSol.backup55 },
  { pos: 1, flags: MEMO_FLAG.DEPOSIT_SB, vt: noteJupSpent.viewTag, payload: noteJupSpent.backup55 },
  { pos: 2, flags: MEMO_FLAG.CONTACT_CH, vt: linkMemo0.viewTag, payload: linkMemo0.backup55 },
];
mdv.setUint16(16, memoRows.length, true);
memoRows.forEach((m, i) => {
  const off = COMPACT_MEMO_HDR + i * COMPACT_MEMO_ENTRY;
  mp[off] = 0;
  mdv.setUint32(off + 1, m.pos, true);
  mp[off + 5] = m.flags;
  mp.set(m.vt, off + 6);
  mp.set(m.payload, off + 9);
});

const ctp = new Uint8Array(CT_PAGE_SIZE);
ctp.set(utf8(MAGIC.CTP), 0);
new DataView(ctp.buffer).setUint16(16, CT_PAGE_HDR, true);

const poolRaw = new Uint8Array(MASP_POOL_SIZE);
poolRaw.set(utf8(MAGIC.POOL), 0);
const pdv = new DataView(poolRaw.buffer);
poolRaw[14] = forest.sealedCount;
pdv.setUint32(16, forest.nextSeq, true);
pdv.setUint32(32, 1, true);
poolRaw.set(forest.digits, 20);
for (let i = 0; i < ACTIVE_SLOTS; i++) pdv.setUint32(MASP_ACT_BP_OFF + i * 4, forest.activeBasePos[i], true);
for (let i = 0; i < FOREST_SUBTREES; i++) poolRaw.set(digestToBytes(forest.roots[i]), MASP_ROOTS_OFF + i * 32);

const cfgRaw = new Uint8Array(POOL_CONFIG_SIZE);
cfgRaw.set(utf8(MAGIC.CFG), 0);

// Active JUP Card #1 with custom cold reclaimDest + closed SOL Card #0 tombstone
const jupCard = alice.deriveSpendingCard({
  cardNonce: 1,
  assetKind: ASSET_KIND.SPL_TOKEN,
  mintKey: jupMint,
  reclaimDest: coldReclaimDest,
  inactivitySlots: 432_000n,
});
const jupCfg = computeCardConfigHash({
  assetKind: ASSET_KIND.SPL_TOKEN,
  mintKey: jupMint,
  wotsRoot: jupCard.root,
  recoveryRoot: jupCard.recoveryRoot,
  reclaimDest: coldReclaimDest,
  inactivitySlots: 432_000n,
});
const jupCardAddr = cardPda(DEFAULT_PROGRAM_ID, jupCard.cardId, jupCfg).address;
const jupCardAta = cardAtaPda(DEFAULT_PROGRAM_ID, jupCardAddr).address;
const rawJupCard = new Uint8Array(CARD_ACCOUNT_SIZE);
const cdv = new DataView(rawJupCard.buffer);
rawJupCard.set(utf8(MAGIC.CARD), 0);
rawJupCard.set(jupCard.cardId, 8);
rawJupCard.set(jupCard.root, 40);
rawJupCard[72] = ASSET_KIND.SPL_TOKEN;
rawJupCard[73] = 6;
cdv.setUint16(76, 5, true); // 5 taps used -> 1,019 remaining
rawJupCard.set(pubkeyBytes(jupMint), 80);
rawJupCard.set(pubkeyBytes(SPL_TOKEN_PROGRAM_ID), 112);
rawJupCard.set(jupCard.recoveryRoot, 144);
rawJupCard.set(pubkeyBytes(coldReclaimDest), 176);
cdv.setBigUint64(208, 432_000n, true);
rawJupCard.set(pubkeyBytes(jupCardAta), 224);
rawJupCard.set(jupCfg, 256);

const rawJupCardAta = new Uint8Array(165);
new DataView(rawJupCardAta.buffer).setBigUint64(64, 2_000_000n, true);

const solCard0 = alice.deriveSpendingCard({
  cardNonce: 0,
  assetKind: ASSET_KIND.NATIVE_SOL,
  mintKey: new Uint8Array(32),
  reclaimDest: ownerPubkey,
  inactivitySlots: 432_000n,
});
const solCfg0 = computeCardConfigHash({
  assetKind: ASSET_KIND.NATIVE_SOL,
  mintKey: new Uint8Array(32),
  wotsRoot: solCard0.root,
  recoveryRoot: solCard0.recoveryRoot,
  reclaimDest: ownerPubkey,
  inactivitySlots: 432_000n,
});
const solCard0Addr = cardPda(DEFAULT_PROGRAM_ID, solCard0.cardId, solCfg0).address;
const rawTombstone = new Uint8Array(CARD_TOMBSTONE_SIZE);
rawTombstone.set(utf8(MAGIC.CARD_CLOSED), 0);

// Expired 2-TX DeFi Escrow Ticket for nfJupSpent
const srcVaultAddr = assetVaultPda(DEFAULT_PROGRAM_ID, 0, jupAsset).address;
const dstVaultAddr = assetVaultPda(DEFAULT_PROGRAM_ID, 0, usdcAsset).address;
const ticketAddr = defiTicketPda(DEFAULT_PROGRAM_ID, 0, nfJupSpent).address;
const rawTicket = new Uint8Array(DEFI_TICKET_SIZE);
const tdv = new DataView(rawTicket.buffer);
rawTicket.set(utf8(MAGIC.TKT), 0);
rawTicket[14] = 1;
tdv.setBigUint64(16, 5_000_000n, true);
tdv.setBigUint64(24, 2_000_000n, true);
tdv.setBigUint64(32, 900n, true);
rawTicket.set(nfJupSpent, 56);
rawTicket.set(pubkeyBytes(srcVaultAddr), 88);
rawTicket.set(pubkeyBytes(dstVaultAddr), 120);
tdv.setBigUint64(394, 5_000_000n, true);

const mkVault = (aid, mint) => {
  const b = new Uint8Array(ASSET_VAULT_SIZE);
  const dv = new DataView(b.buffer);
  b.set(utf8(MAGIC.VAULT), 0);
  dv.setUint32(12, aid[0], true);
  dv.setUint32(16, aid[1], true);
  b[20] = ASSET_KIND.SPL_TOKEN;
  b[21] = 6;
  b.set(pubkeyBytes(mint), 32);
  b.set(pubkeyBytes(SPL_TOKEN_PROGRAM_ID), 64);
  return b;
};

const dirAddr = stealthDirPda(DEFAULT_PROGRAM_ID, ownerPubkey).address;
const rawDir = new Uint8Array(STEALTH_DIR_SIZE);
rawDir.set(utf8(MAGIC.DIR), 0);
rawDir.set(pubkeyBytes(ownerPubkey), 8);
rawDir.set(digestToBytes(alice.ownerPk), 40);
rawDir[72] = KEM_MODE_XWING;
rawDir.set(alice.xwingPk, STEALTH_DIR_HDR);

const accounts = new Map([
  [maspPoolPda(DEFAULT_PROGRAM_ID, 0).address, { data: poolRaw, owner: DEFAULT_PROGRAM_ID, lamports: 5_000_000n }],
  [poolConfigPda(DEFAULT_PROGRAM_ID, 0).address, { data: cfgRaw, owner: DEFAULT_PROGRAM_ID, lamports: 5_000_000n }],
  [leafPagePda(DEFAULT_PROGRAM_ID, 0, 0).address, { data: lp, owner: DEFAULT_PROGRAM_ID, lamports: 5_000_000n }],
  [nfPagePda(DEFAULT_PROGRAM_ID, 0, 0).address, { data: nfp, owner: DEFAULT_PROGRAM_ID, lamports: 5_000_000n }],
  [memoPagePda(DEFAULT_PROGRAM_ID, 0, 0).address, { data: mp, owner: DEFAULT_PROGRAM_ID, lamports: 5_000_000n }],
  [ctPagePda(DEFAULT_PROGRAM_ID, 0, 0).address, { data: ctp, owner: DEFAULT_PROGRAM_ID, lamports: 5_000_000n }],
  [jupCardAddr, { data: rawJupCard, owner: DEFAULT_PROGRAM_ID, lamports: 2_895_360n }],
  [jupCardAta, { data: rawJupCardAta, owner: SPL_TOKEN_PROGRAM_ID, lamports: 2_039_280n }],
  [solCard0Addr, { data: rawTombstone, owner: DEFAULT_PROGRAM_ID, lamports: 1_000_000n }],
  [ticketAddr, { data: rawTicket, owner: DEFAULT_PROGRAM_ID, lamports: 4_000_000n }],
  [srcVaultAddr, { data: mkVault(jupAsset, jupMint), owner: DEFAULT_PROGRAM_ID, lamports: 3_000_000n }],
  [dstVaultAddr, { data: mkVault(usdcAsset, USDC_MINT), owner: DEFAULT_PROGRAM_ID, lamports: 3_000_000n }],
  [dirAddr, { data: rawDir, owner: DEFAULT_PROGRAM_ID, lamports: 10_000_000n }],
]);

// Offline synthetic Solana RPC fixture (zero live network calls; real apps pass a live SolanaRpcClient)
const rpc = {
  async getSlot() { return 901; },
  async getMinimumBalanceForRentExemption() { return 2_895_360n; },
  async getAccountInfo(pk) { return accounts.get(pk) ?? null; },
  async getMultipleAccounts(pks) { return pks.map((pk) => accounts.get(pk)?.data ?? null); },
  async getMultipleAccountsRich(pks) { return pks.map((pk) => accounts.get(pk) ?? null); },
  async getProgramAccounts(_programId, opts) {
    const sizeFilter = opts?.filters?.find((f) => typeof f?.dataSize === "number")?.dataSize;
    if (sizeFilter === DEFI_TICKET_SIZE) {
      return [{ pubkey: ticketAddr, lamports: 4_000_000n, owner: DEFAULT_PROGRAM_ID, executable: false, data: rawTicket }];
    }
    if (sizeFilter === CARD_ACCOUNT_SIZE) {
      return [{ pubkey: jupCardAddr, lamports: 2_895_360n, owner: DEFAULT_PROGRAM_ID, executable: false, data: rawJupCard }];
    }
    return [];
  },
};

// 1. Optional Gateway public ledger-pages sync (mocked Gateway fixture cross-checked against our synthetic RPC fixture; real apps verify against live Solana RPC)
const verifiedLedger = await syncLedgerFromGateway(
  {
    async ledgerPages() {
      return {
        protocol: "audren-gateway/v1",
        epoch: 0,
        programId: DEFAULT_PROGRAM_ID,
        cluster: "mainnet-beta",
        snapshotNextSeq: 3,
        nextSeq: 3,
        nfCount: 1,
        leafPageCount: 1,
        nfPageCount: 1,
        memoPageCount: 1,
        ctPageCount: 1,
        poolBase64: bytesToBase64(poolRaw),
        configBase64: bytesToBase64(cfgRaw),
        checkpointRingBase64: null,
        leafPages: [{ pageId: 0, dataBase64: bytesToBase64(lp) }],
        nfPages: [{ pageId: 0, dataBase64: bytesToBase64(nfp) }],
        memoPages: [{ pageId: 0, dataBase64: bytesToBase64(mp) }],
        ctPages: [{ pageId: 0, dataBase64: bytesToBase64(ctp) }],
        hasMore: false,
        nextCursor: { fromLeafPage: 1, fromNfPage: 1, fromMemoPage: 1, fromCtPage: 1 },
      };
    },
  },
  // This synthetic fixture has no ImtShard accounts, so shard-root verification is switched off HERE ONLY.
  // Real apps leave `verifyTouchedShards` at its default (on).
  { rpc, verifyTouchedShards: false },
);

// 2. One-call portfolio recovery (Vault + Cards + Claim Links + Open DeFi Escrows + Short Address!)
const portfolio = await recoverWalletPortfolio(alice, rpc, {
  cluster: "mainnet-beta",
  ledger: verifiedLedger,
  ownerPubkey,
});
assert.equal(portfolio.vault.balancesByAsset.length, 1);
assert.equal(portfolio.vault.balancesByAsset[0].totalAtomic, 500_000_000n);
assert.equal(portfolio.cards.active.length, 1);
assert.equal(portfolio.cards.active[0].balance, 2_000_000n);
assert.equal(portfolio.cards.active[0].remainingTaps, 1019);
assert.equal(
  verifyCardReclaimSig({
    cardId: portfolio.cards.active[0].cardId,
    cardPda: portfolio.cards.active[0].address,
    expectedRecoveryRoot: portfolio.cards.active[0].recoveryRoot,
    reclaimDest: portfolio.cards.active[0].reclaimDest,
    sig: portfolio.cards.active[0].signColdReclaim(),
  }),
  true,
);
assert.equal(portfolio.claimLinks.claimable.length, 1);
assert.equal(portfolio.claimLinks.claimable[0].link, link0.link);
assert.equal(portfolio.openDefiEscrows.length, 1);
assert.equal(portfolio.openDefiEscrows[0].canTimeoutRefund, true);
assert.equal(portfolio.stealthDir?.registered, true);

// 3. Tombstone-aware next card nonce automatically skips closed SOL Card #0 -> Card #1
const nextSol = await findNextUnusedCardNonce(masterSeed, rpc, {
  assetKind: ASSET_KIND.NATIVE_SOL,
  mintKey: new Uint8Array(32),
  reclaimDest: ownerPubkey,
  inactivitySlots: 432_000n,
  cluster: "mainnet-beta",
});
assert.equal(nextSol.displayCardNonce, 1);
assert.deepEqual(nextSol.closedNonces, [0]);

console.log(
  `[portfolio-recovery] OK — 1-call seed recovery found Vault (0.5 SOL), ${portfolio.cards.active.length} active Card (2 JUP, 1019 taps), ${portfolio.claimLinks.claimable.length} unclaimed Link, ${portfolio.openDefiEscrows.length} expired DeFi escrow, & next SOL Card #${nextSol.displayCardNonce}`,
);
