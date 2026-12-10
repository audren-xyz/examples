import org.json.JSONArray
import org.json.JSONObject
import xyz.audren.sdk.*
import java.io.File

// Audren Canonical 6-Building-Block Quickstart (Kotlin SDK — xyz.audren.sdk).
// Hash-based note ownership, hybrid post-quantum confidentiality for
// supported recipient memos, and classical BLS12-381 spend soundness.

private fun hexToBytes(hex: String): ByteArray =
    ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

private fun base58Decode32(s: String): ByteArray {
    val alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    var acc = java.math.BigInteger.ZERO
    val base = java.math.BigInteger.valueOf(58)
    for (ch in s) {
        val idx = alphabet.indexOf(ch)
        require(idx >= 0) { "invalid base58 char" }
        acc = acc.multiply(base).add(java.math.BigInteger.valueOf(idx.toLong()))
    }
    val raw = acc.toByteArray()
    val stripped = if (raw.size > 1 && raw[0] == 0.toByte()) raw.copyOfRange(1, raw.size) else raw
    val leadingZeros = s.takeWhile { it == '1' }.length
    val out = ByteArray(32)
    val totalLen = leadingZeros + stripped.size
    require(totalLen <= 32) { "base58 decoded > 32 bytes" }
    stripped.copyInto(out, destinationOffset = 32 - stripped.size)
    return out
}

private fun bytesToHex(bytes: ByteArray): String =
    bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }

private const val CLASSIC_TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
private const val USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
private const val WSOL_MINT = "So11111111111111111111111111111111111111112"
private val ROOT_RING_EPOCH: UByte = 1u
private val OPEN_PAGE_KIND_MEMO: UByte = 3u

fun main() {
    val envRepo = System.getenv("AUDREN_REPO_DIR")?.takeIf { it.isNotBlank() }
    val specFile = listOfNotNull(
        envRepo?.let { File("$it/spec/test-vectors.json") },
        File("../../spec/test-vectors.json"),
        File("../../../audren/spec/test-vectors.json"),
    ).firstOrNull { it.isFile }
        ?: error("spec/test-vectors.json not found; set AUDREN_REPO_DIR=/path/to/audren")
    val v = JSONObject(specFile.readText())
    check(v.getString("schema") == "audren-test-vectors/v2")

    val pid = canonicalProgramId()
    val poolId = 0u

    // 1. KEYS, DUAL ADDRESSES (aud1 / audpq1) & COMPLIANCE
    // TEST VECTOR ONLY: never use deterministic seeds in production; use SecureRandom.
    val aliceJson = v.getJSONObject("alice")
    val bobJson = v.getJSONObject("bob")
    val aliceSeed = hexToBytes(aliceJson.getString("seed_hex"))
    val bobSeed = hexToBytes(bobJson.getString("seed_hex"))
    val alice = deriveKeysFromSeed(aliceSeed)
    val aliceSub1 = deriveSubaccountKeys(aliceSeed, 1u)
    val bob = deriveKeysFromSeed(bobSeed)
    val sess0 = deriveDefiSessionKeypair(aliceSeed, "kamino", 0uL)
    val aliceFvk = exportFullViewingKey(aliceSeed)
    val bobFvk = exportFullViewingKey(bobSeed)

    check(alice.shortAddress == aliceJson.getString("short_address"))
    check(alice.fullAddress == aliceJson.getString("full_address"))
    val parsedShort = decodeAudrenAddress(alice.shortAddress)
    val parsedFull = decodeAudrenFullAddress(alice.fullAddress)
    check(bytesToHex(parsedShort.spendPk) == aliceJson.getString("spend_pk_hex"))
    check(bytesToHex(parsedFull.xwingPk) == aliceJson.getString("xwing_pk_hex"))
    check(sess0.pubkeyB58 == v.getJSONObject("alice_defi_session_0").getString("pubkey_b58"))

    println("[1/6 KEYS]")
    println("  Program ID    : $pid (v${protocolVersion()})")
    println("  Alice aud1    : ${alice.shortAddress}")
    println("  Alice audpq1  : ${alice.fullAddress.substring(0, 24)}... (${alice.fullAddress.length} chars, X-Wing 1,216 B)")
    println("  Subaccount #1 : ${aliceSub1.shortAddress}")
    println("  DeFi Session 0: ${sess0.pubkeyB58}")
    println("  FVK nk        : ${bytesToHex(aliceFvk.nk)}")

    // 2. CANONICAL audren_pq1_* PDAs
    val pdasJson = v.getJSONObject("pdas")
    val poolPda = derivePoolPda(pid, poolId).address
    val rootsPda = deriveRootsPda(pid, poolId).address
    val treePda = deriveTreePda(pid, poolId).address
    val rentVaultPda = deriveRentVaultPda(pid, poolId).address
    val vaultAuthPda = deriveVaultAuthPda(pid, poolId).address
    val escrow5Pda = deriveEscrowPda(pid, poolId, 5u).address
    val guardianPda = deriveGuardianPda(pid, poolId).address
    val wsolGuardPda = deriveVaultGuardPda(pid, poolId, WSOL_MINT).address
    val bobKemHash = hexToBytes(pdasJson.getString("kem_key_hash_hex"))
    val kemRegPda = deriveKemKeyRegistryPda(pid, bobKemHash).address
    val cpAGlobal = hexToBytes(pdasJson.getString("checkpoint_a_global_hex"))
    val cpSha256 = hexToBytes(pdasJson.getString("checkpoint_sha256_root_hex"))
    val checkpointPda = deriveRootCheckpointPda(pid, poolId, 0u, cpAGlobal, cpSha256).address

    check(poolPda == pdasJson.getJSONObject("pool").getString("address"))
    check(rootsPda == pdasJson.getJSONObject("roots").getString("address"))
    check(treePda == pdasJson.getJSONObject("tree").getString("address"))
    check(rentVaultPda == pdasJson.getJSONObject("rent_vault").getString("address"))
    check(vaultAuthPda == pdasJson.getJSONObject("vault_auth").getString("address"))
    check(escrow5Pda == pdasJson.getJSONObject("escrow").getString("address"))
    check(guardianPda == pdasJson.getJSONObject("guardian").getString("address"))
    check(wsolGuardPda == pdasJson.getJSONObject("vault_guard_wsol").getString("address"))
    check(kemRegPda == pdasJson.getJSONObject("kem_key_registry").getString("address"))
    check(checkpointPda == pdasJson.getJSONObject("root_checkpoint").getString("address"))

    println("[2/6 PDAs & LAYOUTS]")
    println("  Pool #0 PDA   : $poolPda")
    println("  Roots PDA     : $rootsPda")
    println("  Tree PDA      : $treePda")
    println("  RentVault PDA : $rentVaultPda")
    println("  Vault Auth    : $vaultAuthPda")
    println("  Escrow #5 PDA : $escrow5Pda")
    println("  Guardian PDA  : $guardianPda")
    println("  WSOL Guard PDA: $wsolGuardPda")
    println("  KEM Registry  : $kemRegPda")
    println("  RootCheckpoint: $checkpointPda")

    // 3. HYBRID PQ X-WING MEMOS, SELF MEMOS & ZERO-INDEXER COMPACT STORE
    val xwJson = v.getJSONObject("xwing_memos")
    val eseed = hexToBytes(xwJson.getString("kem_eseed_hex"))
    val xwMemo = encryptNoteMemoDerandFfi(bob.fullAddress, 2_500_000uL, WSOL_MINT, "INV-2026-V2", eseed)
    check(bytesToHex(xwMemo.memoEntry) == xwJson.getString("xwing_memo_entry_hex"))
    check(bytesToHex(xwMemo.kemCt) == xwJson.getString("kem_ct_hex"))
    val decXw = tryDecryptMemoEntryFfi(bobFvk, xwMemo.memoEntry, xwMemo.kemCt, false, false)
        ?: error("Bob FVK X-Wing decrypt failed")
    check(decXw.amount == 2_500_000uL)

    val selfMemoEntry = hexToBytes(xwJson.getString("self_memo_entry_hex"))
    val decSelf = tryDecryptMemoEntryFfi(aliceFvk, selfMemoEntry, null, false, false)
        ?: error("Alice FVK self-memo decrypt failed")
    check(decSelf.amount == 750_000uL)

    val nfSample = hexToBytes(pdasJson.getString("nullifier_hex"))
    val nfPda = deriveNullifierPda(pid, poolId, nfSample).address
    val unwrapPda = deriveUnwrapPda(pid, poolId, nfSample).address
    val storeJson = compactStoreNewJson(poolId, 0uL)
    check(storeJson.isNotEmpty())

    println("[3/6 X-WING MEMOS & COMPACT STORE]")
    println("  X-Wing Memo   : ${bytesToHex(xwMemo.memoEntry).substring(0, 16)}... (${xwMemo.memoEntry.size} B + ${xwMemo.kemCt.size} B KEM) -> decrypted ${decXw.amount} lamports (INV-2026-V2)")
    println("  Self Memo     : ${bytesToHex(selfMemoEntry).substring(0, 16)}... (${selfMemoEntry.size} B, 0 KEM) -> decrypted ${decSelf.amount} lamports")
    println("  Nullifier PDA : $nfPda")
    println("  Unwrap PDA    : $unwrapPda")
    println("  CompactStore  : initialized (pool_id=$poolId, indexer=none)")

    // 4. BLS12-381 GROTH16 PROVER & INSTRUCTIONS (0x10..=0x19)
    val ctxJson = v.getJSONObject("context_and_instructions")
    val posJson = v.getJSONObject("poseidon2")
    val memos2 = xwMemo.memoEntry + selfMemoEntry
    val ctxPriv = computeTransactCtxHashFfi(
        FfiTransactCtxHashParams(
            programId = pid,
            poolId = poolId,
            vkId = 0u,
            outputMask = 3u,
            kemMask = 1u,
            assetMode = 0u,
            unwrapWsol = false,
            recipientKey = ByteArray(32),
            relayerFeeKey = ByteArray(32),
            publicAssetId = ByteArray(32),
            publicAmountOut = 0uL,
            relayerFeeAmount = 0uL,
            memosBytes = memos2
        )
    )
    check(bytesToHex(ctxPriv) == ctxJson.getString("transact_private_ctx_hex"))

    val wsolAsset = hexToBytes(posJson.getString("asset_id_wsol_hex"))
    val ctxPub = computeTransactCtxHashFfi(
        FfiTransactCtxHashParams(
            programId = pid,
            poolId = poolId,
            vkId = 0u,
            outputMask = 0u,
            kemMask = 0u,
            assetMode = 1u,
            unwrapWsol = true,
            recipientKey = ByteArray(32) { 0x77.toByte() },
            relayerFeeKey = ByteArray(32) { 0x88.toByte() },
            publicAssetId = wsolAsset,
            publicAmountOut = 900_000uL,
            relayerFeeAmount = 10_000uL,
            memosBytes = ByteArray(0)
        )
    )
    check(bytesToHex(ctxPub) == ctxJson.getString("transact_public_ctx_hex"))

    val canaryCtx = computeSoundnessCanaryCtxFfi(pid, poolId, 0u)
    check(bytesToHex(canaryCtx) == ctxJson.getString("canary_ctx_hex"))

    // Real 192-byte BLS12-381 Groth16 proof via native UniFFI `proveJoinsplitWitnessBytes`
    val g16 = v.getJSONObject("groth16_abi")
    val proved = proveJoinsplitWitnessBytes(
        hexToBytes(g16.getString("witness_hex")),
        hexToBytes(g16.getString("prove_seed_hex"))
    )
    val proof192 = proved.copyOfRange(0, 192)
    val nf0 = proved.copyOfRange(192, 224)
    val nf1 = proved.copyOfRange(224, 256)
    val cm0 = proved.copyOfRange(256, 288)
    val cm1 = proved.copyOfRange(288, 320)
    val cm2 = proved.copyOfRange(320, 352)
    val bInner = proved.copyOfRange(352, 384)
    check(bytesToHex(proof192) == g16.getString("proof_192_hex"))
    check(bytesToHex(nf0) == g16.getString("nf0_hex"))

    val openIx = buildOpenPageIx(pid, sess0.pubkeyB58, OPEN_PAGE_KIND_MEMO, poolId, 1uL, 50_000uL)
    check(bytesToHex(openIx.data) == ctxJson.getString("open_page_memo_data_hex"))

    val vaultWsolAta = deriveAta(vaultAuthPda, CLASSIC_TOKEN_PROGRAM, WSOL_MINT)
    val depIx = buildDepositIx(
        FfiDepositParams(
            programId = pid,
            depositor = sess0.pubkeyB58,
            poolId = poolId,
            mint = WSOL_MINT,
            tokenProgram = CLASSIC_TOKEN_PROGRAM,
            sourceAccount = sess0.pubkeyB58,
            vaultAta = vaultWsolAta,
            amount = 2_500_000uL,
            userPre = xwMemo.userPre,
            memo106 = xwMemo.memoEntry,
            kemCt = xwMemo.kemCt,
            nativeSol = true,
            feeFromAmount = false,
            dynamicMemo = false,
            separateRentPayer = null,
            bundleSeq = 0uL,
            subrootSeq = 0uL,
            memoSeq = 0uL,
            kemSeq = 0uL,
            nextBundleSeq = null,
            nextMemoSeq = null,
            nextKemSeq = null,
            hookAccounts = emptyList()
        )
    )

    val regKemIx = buildRegisterKemKeyIx(pid, sess0.pubkeyB58, bob.xwingPk)

    // Verify the proved witness ctx_hash matches the EXACT Transact withdrawal instruction built below.
    val txWithdrawCtx = computeTransactCtxHashFfi(
        FfiTransactCtxHashParams(
            programId = pid,
            poolId = poolId,
            vkId = 0u,
            outputMask = 0u,
            kemMask = 0u,
            assetMode = 1u,
            unwrapWsol = true,
            recipientKey = base58Decode32(sess0.pubkeyB58),
            relayerFeeKey = ByteArray(32),
            publicAssetId = wsolAsset,
            publicAmountOut = 10_000_000uL,
            relayerFeeAmount = 0uL,
            memosBytes = ByteArray(0)
        )
    )
    val witnessBytes = hexToBytes(g16.getString("witness_hex"))
    check(txWithdrawCtx.contentEquals(witnessBytes.copyOfRange(1744, 1776)))

    val txIx = buildTransactIx(
        FfiTransactParams(
            programId = pid,
            payer = sess0.pubkeyB58,
            poolId = poolId,
            vkId = 0u,
            outputMask = 0u,
            kemMask = 0u,
            rootRingKind = ROOT_RING_EPOCH,
            rootRingIdx = 0u,
            proof192 = proof192,
            nf0 = nf0,
            nf1 = nf1,
            cm0 = cm0,
            cm1 = cm1,
            cm2 = cm2,
            bInner = bInner,
            publicAmountOut = 10_000_000uL,
            relayerFeeAmount = 0uL,
            memos = emptyList(),
            kemCts = emptyList(),
            bundleSeq = 0uL,
            siblingSeq = 0uL,
            subrootSeq = 0uL,
            memoSeq = 0uL,
            nfPageSeq = 0uL,
            kemSeq = null,
            nextBundleSeq = null,
            nextSiblingSeq = null,
            nextMemoSeq = null,
            nextKemSeq = null,
            nextNfSeq = null,
            publicMint = WSOL_MINT,
            publicVaultAta = vaultWsolAta,
            publicTokenProgram = CLASSIC_TOKEN_PROGRAM,
            publicRecipient = sess0.pubkeyB58,
            publicRelayerFeeRecipient = "11111111111111111111111111111111",
            publicUnwrapWsol = true,
            hookAccounts = emptyList()
        )
    )

    val archiveIx = buildArchiveRootIx(pid, sess0.pubkeyB58, poolId, 0u, ROOT_RING_EPOCH, 0u, cpAGlobal, cpSha256)
    check(bytesToHex(archiveIx.data) == ctxJson.getString("archive_root_data_hex"))

    println("[4/6 BLS12-381 GROTH16 & INSTRUCTIONS]")
    println("  OpenPage      : ${openIx.data.size} B (tag=0x%02x, memo page)".format(openIx.data[0].toInt() and 0xff))
    println("  Deposit       : ${depIx.data.size} B (tag=0x%02x, native_sol=true, xwing_kem=true)".format(depIx.data[0].toInt() and 0xff))
    println("  RegisterKemKey: ${regKemIx.data.size} B (tag=0x%02x, xwing_pk=1216 B)".format(regKemIx.data[0].toInt() and 0xff))
    println("  Transact      : ${txIx.data.size} B (tag=0x%02x, ring=$ROOT_RING_EPOCH:0, proof=${proof192.size} B BLS12-381 Groth16, 1 Tx v1)".format(txIx.data[0].toInt() and 0xff))
    println("  ArchiveRoot   : ${archiveIx.data.size} B (tag=0x%02x, dual-root checkpoint)".format(archiveIx.data[0].toInt() and 0xff))
    println("  ctx_hash priv : ${bytesToHex(ctxPriv)}")
    println("  ctx_hash pub  : ${bytesToHex(ctxPub)}")
    println("  ctx_hash cnry : ${bytesToHex(canaryCtx)}")

    // 5. DISCLOSURE & COMPLIANCE (MODES 1, 2, 3)
    val mVec = v.getJSONObject("modes_1_and_3")
    val m1 = JSONObject(mVec.getString("mode1_receipt_json"))
    check(m1.getInt("protocolVersion") == 2 && m1.getInt("poolId").toUInt() == poolId && m1.getString("mint") == WSOL_MINT)
    val wsolMintBytes = byteArrayOf(
        0x06, 0x9b.toByte(), 0x88.toByte(), 0x57, 0xfe.toByte(), 0xab.toByte(), 0x81.toByte(), 0x84.toByte(),
        0xfb.toByte(), 0x68, 0x7f, 0x63, 0x46, 0x18, 0xc0.toByte(), 0x35,
        0xda.toByte(), 0xc4.toByte(), 0x39, 0xdc.toByte(), 0x1a, 0xeb.toByte(), 0x3b, 0x55,
        0x98.toByte(), 0xa0.toByte(), 0xf0.toByte(), 0x00, 0x00, 0x00, 0x00, 0x01
    )
    val sd = FfiSelectiveDisclosureProof(
        recipientSpendPk = hexToBytes(m1.getString("recipientSpendPkHex")),
        mint = wsolMintBytes,
        amount = m1.getString("amount").toULong(),
        tweak = hexToBytes(m1.getString("tweakHex")),
        effectiveBlinding = hexToBytes(m1.getString("effectiveBlindingHex")),
        stealthOwner = hexToBytes(m1.getString("stealthOwnerHex")),
        commitment = hexToBytes(m1.getString("commitmentHex")),
        bundleIndex = m1.getString("bundleIndex").toULong(),
        slotInBundle = m1.getInt("slotInBundle").toUByte()
    )
    val leaf0 = hexToBytes(v.getJSONObject("forest").getJSONArray("inserted_leaves_hex").getString(0))
    check(verifySelectiveDisclosureProof(sd, leaf0, null))
    check(!verifySelectiveDisclosureProof(sd.copy(amount = sd.amount + 1uL), leaf0, null))

    val bpHeader = mVec.getString("mode3_header")
    val bpJson = decodeBalanceProofHeaderFfi(bpHeader)
    check(encodeBalanceProofHeaderFfi(bpJson) == bpHeader)
    val bpDomain = mVec.getString("mode3_verifier_domain")
    val bpChallenge = deriveGatewayHoldingsChallengeFfi(bpDomain, WSOL_MINT, 0uL)
    check(bytesToHex(bpChallenge) == mVec.getString("mode3_challenge_hex"))
    val bpExp = FfiBalanceProofExpectation(
        programId = pid,
        poolId = 0u,
        expectedVkId = 0u,
        mint = WSOL_MINT,
        minThreshold = 10_000_000uL,
        verifierDomain = bpDomain,
        challenge = bpChallenge,
        nowUnixOverride = 1_800_000_000uL,
        checkExpiry = true,
        requireExpiry = true,
        allowRetiredVkCheckpoints = false,
        maxSubProofs = 8u
    )
    val bpSummary = verifyThresholdBalanceProofCryptoFfi(bpJson, bpExp)
    val bpRpc = balanceProofRpcAccountsFfi(bpJson, bpExp)
    check(bpRpc.rootsPda == rootsPda)
    check(bpRpc.nullifierPdas.size == 1)

    println("[5/6 DISCLOSURE & COMPLIANCE]")
    println("  Mode 1 proof  : verified against canonical test-vector bundle leaf (tampered rejected)")
    println("  Mode 2 FVK    : read-only (spend_pk + nk + xwing_seed, zero spend authority)")
    println("  Mode 3 proof  : offline BLS12-381 ZK >= ${bpSummary.provenThreshold} lamports verified (header ${bpHeader.length} B, ${bpRpc.nullifierPdas.size} nullifier)")

    // 6. GATEWAY & ESCROW CPI
    val escrowUsdcAta = deriveAta(escrow5Pda, CLASSIC_TOKEN_PROGRAM, USDC_MINT)
    val escrowWsolAta = deriveAta(escrow5Pda, CLASSIC_TOKEN_PROGRAM, WSOL_MINT)

    println("[6/6 GATEWAY & ESCROW CPI]")
    println("  Default gateway : ${defaultGatewayUrl()}")
    println("  Escrow #5 ATAs: usdc=$escrowUsdcAta, wsol=$escrowWsolAta")
    println("  Excluded DEXes: ${jupiterCpiExcludedDexes().joinToString(",")}")
}
