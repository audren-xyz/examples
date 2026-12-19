import assert from "node:assert/strict";
import {
  DEFAULT_PROGRAM_ID,
  KaminoPrivateClient,
  USDC_MINT,
  sha256Slices,
} from "@audren-xyz/sdk";

const kamino = new KaminoPrivateClient(DEFAULT_PROGRAM_ID);
const nf1 = sha256Slices(new TextEncoder().encode("audren-kamino-nf1"));
const plan = kamino.planPrivateVaultDeposit({
  epoch: 0,
  nf1,
  vaultAddress: "HDsayqAsDwy3QvANGqh2yN7Zqq EducatorVault11111111111111".replace(" ", ""),
  depositMint: USDC_MINT,
  shareMint: "27G8MtK7VtTcCHkpASjSDdkWWYfoqT6ggEuKidVJidD4",
  amount: 50_000_000n,
  minSharesOut: 49_000_000n,
});
assert.equal(plan.kind, "kamino-vault-deposit");
assert.equal(plan.programId, KaminoPrivateClient.KVAULT_PROGRAM_ID);
assert.ok(plan.escrowAuthorityPda);
console.log(
  `[kamino-private-defi] OK — kvault=${plan.programId} ephemeralEscrow=${plan.escrowAuthorityPda} amountIn=${plan.amountIn}`,
);
