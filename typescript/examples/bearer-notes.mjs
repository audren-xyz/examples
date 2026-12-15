import assert from "node:assert/strict";
import { decodeBearerLink, encodeBearerLink } from "@audren-xyz/sdk";

const seed = new Uint8Array(32).fill(0x42);
const link = encodeBearerLink(seed, new Uint8Array([0x00, 0x01]));
assert.ok(link.startsWith("audb1"));
const dec = decodeBearerLink(link);
assert.ok(dec && dec.bearerSeed[0] === 0x42);
console.log(`[bearer-notes] OK — portable bearer link roundtrip (${link.slice(0, 26)}...)`);
