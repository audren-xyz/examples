import assert from "node:assert/strict";
import { AudrenWallet, WSOL_MINT, decodeTxMemoBody, deriveAssetIdKb, deriveChannelSs, digestToBytes, encodeTxMemo, xwingDecapsulate, xwingEncapsulate } from "@audren-xyz/sdk";
import { computeNoteCmKb } from "@audren-xyz/sdk";

const merchant = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x77));
const enc = xwingEncapsulate(merchant.view.xwingPk);
const chan = deriveChannelSs(xwingDecapsulate(merchant.view.xwingSeed, enc.ciphertext));
const wsol = deriveAssetIdKb(WSOL_MINT);
const nf0 = merchant.view.spendPk;
const inv = encodeTxMemo(chan, nf0, 1, merchant.view.spendPk, wsol, 25_000_000n, 0);
const cm = computeNoteCmKb(inv.stealth, wsol, 25_000_000n, inv.effBlind4);
const dec = decodeTxMemoBody(chan, digestToBytes(nf0), 1, merchant.view.spendPk, digestToBytes(cm), inv.memo, [wsol]);
assert.ok(dec && dec.amount === 25_000_000n);
console.log(`[merchant-invoicing] OK — PQ Contact Channel invoice decrypted (${inv.memo.length} B memo)`);
