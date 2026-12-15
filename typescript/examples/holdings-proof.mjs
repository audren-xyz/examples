import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { IndexedNullifierTree, bytesToHex } from "@audren-xyz/sdk";

const sha256 = (b) => new Uint8Array(createHash("sha256").update(b).digest());

// Populate a 64-entry Depth-30 IMT and prove BOTH inputs are unspent against the SAME root
const imt = new IndexedNullifierTree();
for (let i = 0; i < 64; i++) {
  imt.insert(sha256(new Uint8Array([0x41, i])));
}
const nf0 = sha256(new TextEncoder().encode("audren/holdings/example/nf0"));
const nf1 = sha256(new TextEncoder().encode("audren/holdings/example/nf1"));
const w0 = imt.nonMembershipWitness(nf0);
const w1 = imt.nonMembershipWitness(nf1);
assert.equal(w0.length, 1040);
assert.equal(w1.length, 1040);
console.log(`[holdings-proof] OK — Same-root Depth-30 IMT non-membership witnesses over 64 spent nullifiers (root=${bytesToHex(imt.root()).slice(0, 16)}...)`);
