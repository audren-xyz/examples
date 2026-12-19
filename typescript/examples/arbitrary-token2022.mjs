import assert from "node:assert/strict";
import {
  ASSET_KIND,
  AudrenWallet,
  DEFAULT_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  assetVaultPda,
  computeToken2022TransferFee,
  deriveAssetId,
  ixDepositMasp,
  ixRegisterAssetVault,
  sealSelfBackupRandom,
} from "@audren-xyz/sdk";

// Example compatible Token-2022 mint with TransferFeeConfig (no PermanentDelegate/NonTransferable/TransferHook) — zero hardcoded mint allowlists!
const customT22Mint = "2eRxSTNFwcUsXWeiMGPRtu6tEmin2RAH4BWL9XaBFv1B";
const t22AssetId = deriveAssetId(customT22Mint);
const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x61));
const payer = "11111111111111111111111111111111";

const regIx = ixRegisterAssetVault({
  payerOrAuth: payer,
  epoch: 0,
  assetKind: ASSET_KIND.TOKEN_2022,
  mint: customT22Mint,
  tokenProg: TOKEN_2022_PROGRAM_ID,
});
assert.equal(regIx.data[0], 0x02);
assert.equal(regIx.data.length, 83);

// Exact Token-2022 ceiling fee accounting for 1-hop shield & 1-hop SpendMasp partial withdrawal
const gross = 100_000_000n;
const fee = computeToken2022TransferFee(gross, 250, 10_000_000n);
assert.equal(fee, 2_500_000n);
const netShielded = gross - fee;

const sb = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, netShielded, t22AssetId);
const depIx = ixDepositMasp({
  depositor: payer,
  epoch: 0,
  assetKind: ASSET_KIND.TOKEN_2022,
  mint: customT22Mint,
  tokenProg: TOKEN_2022_PROGRAM_ID,
  userAta: payer,
  grossAmount: gross,
  ownerPk: alice.ownerPk,
  rho: sb.rho,
  leafPageId: 0,
  sb55: { viewTag: sb.viewTag, backup55: sb.backup55, memoPageId: 0 },
});
assert.equal(depIx.data[0], 0x03);
const vaultAddr = assetVaultPda(DEFAULT_PROGRAM_ID, 0, t22AssetId).address;
console.log(
  `[arbitrary-token2022] OK — Permissionless Token-2022 vault=${vaultAddr}, gross=${gross} -> fee=${fee} -> shielded=${netShielded}`,
);
