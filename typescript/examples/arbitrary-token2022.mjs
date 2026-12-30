import assert from "node:assert/strict";
import {
  AudrenWallet,
  DEFAULT_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  assetVaultPda,
  computeToken2022TransferFee,
  deriveAssetId,
  ixDepositMasp,
  ixRegisterAssetVault,
  parseMintAccountData,
  sealSelfBackupRandom,
} from "@audren-xyz/sdk";

// Verify Token-2022 Group/Member extensions (20..23) are allowlisted and Pausable (26) is blocked
const mkT22Data = (exts) => {
  const buf = new Uint8Array(166 + exts.reduce((s, [, n]) => s + 4 + n, 0));
  buf[44] = 6; buf[45] = 1; buf[165] = 1;
  const dv = new DataView(buf.buffer);
  let off = 166;
  for (const [t, n] of exts) { dv.setUint16(off, t, true); dv.setUint16(off + 2, n, true); off += 4 + n; }
  return buf;
};
assert.equal(
  parseMintAccountData("2eRxSTNFwcUsXWeiMGPRtu6tEmin2RAH4BWL9XaBFv1B", TOKEN_2022_PROGRAM_ID, mkT22Data([[20, 64], [21, 80], [22, 64], [23, 72]])).unsupportedReason,
  undefined,
);
assert.ok(
  parseMintAccountData("2eRxSTNFwcUsXWeiMGPRtu6tEmin2RAH4BWL9XaBFv1B", TOKEN_2022_PROGRAM_ID, mkT22Data([[26, 33]])).unsupportedReason,
);

// Example compatible Token-2022 mint with TransferFeeConfig (no PermanentDelegate/NonTransferable/TransferHook) — zero hardcoded mint allowlists!
const customT22Mint = "2eRxSTNFwcUsXWeiMGPRtu6tEmin2RAH4BWL9XaBFv1B";
// `attempt` is 0 unless another mint already holds that asset id: `(await findAsset(rpc, { mint, decimals })).asset` tells.
const asset = { mint: customT22Mint, decimals: 6, attempt: 0 };
const t22AssetId = deriveAssetId(asset.mint, asset.decimals, asset.attempt);
const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x61));
const payer = "11111111111111111111111111111111";

const regIx = ixRegisterAssetVault({
  payerOrAuth: payer,
  epoch: 0,
  asset,
  tokenProg: TOKEN_2022_PROGRAM_ID,
});
assert.equal(regIx.data[0], 0x02);
assert.equal(regIx.data.length, 84);

// Exact Token-2022 ceiling fee accounting for 1-hop shield & 1-hop SpendMasp partial withdrawal
const gross = 100_000_000n;
const fee = computeToken2022TransferFee(gross, 250, 10_000_000n);
assert.equal(fee, 2_500_000n);
const netShielded = gross - fee;

const sb = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, netShielded, t22AssetId);
const depIx = ixDepositMasp({
  depositor: payer,
  epoch: 0,
  asset,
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
