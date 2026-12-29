import xyz.audren.sdk.*

/**
 * What a wallet does with a failed ledger read. The exception type names the cause; read again only
 * when either the MaspPool or PoolConfig bytes changed since they were read (a deposit, spend, or
 * history catch-up landed mid-read), at most 4 attempts in total. When neither changed, the same
 * read cannot succeed.
 */
fun shouldReadAgain(
    error: AudrenFfiException,
    poolAtRead: ByteArray,
    poolNow: ByteArray,
    cfgAtRead: ByteArray,
    cfgNow: ByteArray,
    attempt: Int,
): Boolean {
    if (attempt >= 4 || (poolNow.contentEquals(poolAtRead) && cfgNow.contentEquals(cfgAtRead))) return false
    return error is AudrenFfiException.InconsistentSnapshot ||
        error is AudrenFfiException.StaleSnapshot ||
        error is AudrenFfiException.MalformedAccount
}

fun main() {
    val seed = ByteArray(32) { 0x33 }
    val wallet = audrenWalletFromSeed(seed)
    val programId = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt"
    val poolPda = audrenPdaMaspPool(programId, 0u)
    val reclaimDest = "3uWi9x2SRpmjztkpkr2WWeBoVq3exjXG2YfDWLvm8KsQ"
    val nativeMint = ByteArray(32)

    val card = audrenCardDerive(
        programId,
        seed,
        0uL,
        0u.toUByte(),
        nativeMint,
        reclaimDest,
        216_000uL,
    )
    val reclaimSig = audrenCardSignReclaim(
        programId,
        seed,
        0uL,
        0u.toUByte(),
        nativeMint,
        reclaimDest,
        216_000uL,
    )
    check(reclaimSig.size == 576)
    check(wallet.fvkBech32.startsWith("audfvk1"))
    check(wallet.ivkBech32.startsWith("audivk1"))
    check(audrenCardVerifyReclaim(card.cardId, card.cardPda, card.recoveryRoot, reclaimDest, reclaimSig))

    // Card tap: the signing randomness is derived from the seed and the message, so a retry of the same
    // payment is byte-identical. `persistedNextTap` is the wallet's own durable counter: store
    // `leafIdx + 1` BEFORE releasing a signature, and a leaf below the counter is never signed again.
    val merchant = "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T"
    fun signTap(persistedNextTap: Int, leafIdx: Int, amount: ULong): ByteArray = audrenCardSignTap(
        programId, seed, 0uL, 0u.toUByte(), nativeMint, reclaimDest, 216_000uL,
        persistedNextTap.toUShort(), leafIdx.toUShort(), merchant, null, amount, 0uL, 0u.toUByte(), 500uL,
    )
    val tapSig = signTap(0, 0, 5_000_000uL)
    check(tapSig.size == 896)
    check(signTap(0, 0, 5_000_000uL).contentEquals(tapSig))
    check(runCatching { signTap(1, 0, 9_000_000uL) }.isFailure)
    // The tap landed only when the on-chain card's `accountNextTap` equals `leafIdx + 1` (here: 1).
    // A higher value means a different tap landed; a closed card is no evidence of payment.

    // Seed-scoped Claim Link + own DeFi escrow tickets matched locally among ALL program tickets
    val link0 = audrenCreateSenderBearerLink(seed, programId, "mainnet-beta", 0u, 0uL, nativeMint)
    check(link0.link.startsWith("audb1"))
    val constants = audrenProtocolConstants()
    fun ticketAccount(nf1: ByteArray): ByteArray {
        val d = ByteArray(constants.defiTicketSize.toInt())
        "AUDRTKT1".toByteArray(Charsets.UTF_8).copyInto(d, 0)
        nf1.copyInto(d, 56)
        return d
    }
    val ownNullifier = ByteArray(32) { 0xAA.toByte() }
    // `ticketAccounts`: every DefiTicket account of the program (one getProgramAccounts by size);
    // `ownNullifiers`: the nullifiers of the wallet's recovered notes. Nothing wallet-specific is queried.
    val ownTickets = audrenMatchDefiTickets(
        programId,
        0u,
        listOf(ticketAccount(ByteArray(32) { 0xBB.toByte() }), ticketAccount(ownNullifier)),
        listOf(ownNullifier),
    )
    check(ownTickets.size == 1)

    // Scoped Single-TX View Key (`audtx1...`) verified directly against an 8,256 B LeafPage (zero other TXs revealed!)
    val nativeAsset = audrenDeriveAssetId(nativeMint)
    val sb = audrenSelfBackupSeal(
        wallet.fvkBech32,
        1_500_000_000uL,
        nativeAsset,
        "INV-2026-01".toByteArray(Charsets.UTF_8),
        null, // fresh OS randomness
    )
    val txViewKey = audrenEncodeTxViewKey(
        "mainnet-beta",
        programId,
        0u,
        0u,
        1_500_000_000uL,
        nativeMint,
        wallet.ownerPk,
        sb.rho,
        "INV-2026-01".toByteArray(Charsets.UTF_8),
        null,
    )
    check(txViewKey.startsWith("audtx1"))
    val decTx = audrenDecodeTxViewKey(txViewKey)
    val leafPage = ByteArray(8_256)
    "AUDRLFP1".toByteArray(Charsets.UTF_8).copyInto(leafPage, 0)
    leafPage[16] = 1
    decTx.commitment.copyInto(leafPage, 64)
    // The verifier names the program and cluster it read the page from (null = canonical program, mainnet-beta).
    // One page is as trustworthy as the RPC endpoint that served it; `audrenVerifySelectiveDisclosureBundle`
    // authenticates every LeafPage against the MaspPool roots.
    // A note stores a 62-bit asset id, not the mint: the pool's AssetVault account for that id names the token.
    val assetVault = ByteArray(288)
    "AUDRVLT1".toByteArray(Charsets.UTF_8).copyInto(assetVault, 0)
    nativeAsset.copyInto(assetVault, 12)
    check(audrenVerifyTxViewKeyLeafPage(txViewKey, leafPage, assetVault, null, null))
    check(!audrenVerifyTxViewKeyLeafPage(txViewKey, leafPage, assetVault, null, "devnet"))

    // Wallet sync: a failed ledger read names its cause by exception type (see `shouldReadAgain`).
    // After a successful `audrenGmaRecoverWallet`, store `result.floors` per (cluster, program, epoch)
    // and pass it back as `FfiLedgerAccounts.floors` on the next read of that epoch.
    try {
        audrenPlanLedgerFetch(ByteArray(0), ByteArray(0))
        error("an empty account is not a MaspPool")
    } catch (e: AudrenFfiException.MalformedAccount) {
        check(!shouldReadAgain(e, ByteArray(0), ByteArray(0), ByteArray(0), ByteArray(0), 1))
        check(shouldReadAgain(e, ByteArray(0), byteArrayOf(1), ByteArray(0), ByteArray(0), 1))
        check(shouldReadAgain(e, ByteArray(0), ByteArray(0), ByteArray(0), byteArrayOf(1), 1))
        check(!shouldReadAgain(e, ByteArray(0), byteArrayOf(1), ByteArray(0), ByteArray(0), 4))
    }

    // Relying party (Mode 3): state your own terms; a grant that differs is refused before any proof is read.
    // Unstated terms are the strict defaults: mainnet-beta, canonical program, epoch 0, live snapshot,
    // single-use requests, proofs valid for at most one hour.
    val desk = FfiGrantExpectations(mintBytes = nativeMint, minAmount = 1_000_000_000uL, recipient = "desk.example")
    val devnetGrant = FfiPermissionGrant(
        grantId = ByteArray(32) { 9 }, cluster = "devnet", programId = programId, epoch = 0u,
        recipient = "desk.example", purpose = "Eligibility", mintBytes = nativeMint, minAmount = 1_000_000_000uL,
        validFromSec = 0uL, validUntilSec = null, cadenceSec = 0uL, maxUses = null, proofTtlSec = 300uL,
        historicalSnapshot = null, singleUse = true, revokedAtSec = null,
    )
    val issued = FfiPermissionRequestTerms(
        java.security.SecureRandom().generateSeed(32), 0uL, 0uL, 0uL, 300uL,
    )
    val fromWallet = FfiMode3Presentation(
        FfiPermissionRequest(
            devnetGrant.grantId, issued.requestNonce, 0uL, 0uL, 0uL, 300uL,
            FfiPermissionSnapshot(1uL, 0u, 0u, nativeMint, emptyList()),
        ),
        FfiMode3Proof(
            suiteId = 0u, programId = programId, epoch = 0u, expiresAtSlot = 0uL, verifierId = ByteArray(0), scopeId = 1u,
            proof = ByteArray(0), nf1 = ByteArray(0), nf2 = null, cmSurplus = ByteArray(0), imtShard1 = 0u,
            imtNextIdx1 = 0u, imtWitness1 = ByteArray(0), imtShard2 = null, imtNextIdx2 = null, imtWitness2 = null,
            threshold = 0uL, assetId = ByteArray(0), challenge = ByteArray(0),
        ),
    )
    // When a verdict is ok, store all its `useKeys` in one transaction under a unique key BEFORE granting anything.
    val verdict = audrenVerifyMode3Presentation(desk, devnetGrant, issued, fromWallet, ByteArray(0), emptyList(), assetVault, null, 1uL, 1uL)
    check(!verdict.ok && verdict.code == "ClusterMismatch")

    println("[kotlin quickstart] OK — fullAddr=${wallet.fullAddress.take(24)}... fvk=${wallet.fvkBech32.take(14)}... txViewKey=${txViewKey.take(16)}... maspPool=${poolPda.address} card=${card.cardPda} reclaimSig=${reclaimSig.size} B claimLinkLen=${link0.link.length} ticket=${ownTickets[0].ticketPda} tapSig=${tapSig.size} B mode3=${verdict.code ?: "ok"}")
}
