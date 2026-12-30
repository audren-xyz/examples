import assert from "node:assert/strict";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import {
  AudrenWallet,
  RedundantForestClient,
  SPEND_FLAGS,
  SUITE_1IN_UNION,
  computeSpendCtx,
  deriveNativeSolAssetId,
  proveFvk,
  sealSelfBackupRandom,
  verifyFvk,
} from "@audren-xyz/sdk";
import { AudrenWasmProver } from "@audren-xyz/sdk/prover";

const wasmPath = fileURLToPath(new URL("../../../audren/packages/sdk/wasm/audren_prover.wasm", import.meta.url));
const prover = await AudrenWasmProver.fromBytes(new Uint8Array(fs.readFileSync(wasmPath)));

const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x11));
const bob = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x22));
const solAsset = deriveNativeSolAssetId();

const dep = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 2_000_000_000n, solAsset);
const forest = new RedundantForestClient();
const gpos = forest.append(dep.cm);

const chg = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 500_000_000n, solAsset);
const bobOut = sealSelfBackupRandom(bob.selfBackupKey, bob.ownerPk, 1_500_000_000n, solAsset);
const domainCtx = computeSpendCtx({
  epoch: 0,
  suiteId: SUITE_1IN_UNION,
  flags: SPEND_FLAGS.HAS_CHG | SPEND_FLAGS.HAS_BOB,
  targetSeq: forest.nextSeq,
  pubAmount: 0n,
  relayerFee: 0n,
});

const proved = prover.proveSpend({
  suiteId: SUITE_1IN_UNION,
  domainCtx,
  forestRoots: forest.forestRoots(),
  forestBasePos: forest.forestBasePos(),
  in1: forest.witnessFor(alice.spendSk, alice.nk, dep.rho, 2_000_000_000n, solAsset, gpos),
  chgOwnerPk: alice.ownerPk,
  chgRho: chg.rho,
  chgAmount: 500_000_000n,
  hasChg: true,
  bobOwnerPk: bob.ownerPk,
  bobRho: bobOut.rho,
  bobAmount: 1_500_000_000n,
  hasBob: true,
  pubTotal: 0n,
  pubAsset: [0, 0],
});
const ok = prover.verifySpend({
  suiteId: SUITE_1IN_UNION,
  domainCtx,
  forestRoots: forest.forestRoots(),
  forestBasePos: forest.forestBasePos(),
  nf1: proved.nf1,
  nf2: proved.nf2,
  cmChg: proved.cmChg,
  hasChg: true,
  cmBob: proved.cmBob,
  hasBob: true,
  pubTotal: 0n,
  pubAsset: [0, 0],
  proofBytes: proved.proofBytes,
});
assert.equal(ok, true);

// A full viewing key carries a proof that it belongs to the vault it names, so whoever receives it can check it.
const viewingKey = await proveFvk(prover, alice.identity);
assert.ok(viewingKey.startsWith("audfvk1"));
assert.deepEqual(verifyFvk(prover, viewingKey).ownerPk, alice.ownerPk);
const changed = viewingKey.slice(0, -1) + (viewingKey.endsWith("q") ? "p" : "q");
assert.throws(() => verifyFvk(prover, changed), /viewing key/);

// The key for incoming payments only, e.g. for a shop's server.
assert.ok(alice.ivkBech32().startsWith("audivk1"));
console.log(`[quickstart] OK: spend proof of ${proved.proofBytes.length} B verified, viewing key ${viewingKey.slice(0, 14)}… checked`);
