import xyz.audren.sdk.*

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
    val link0 = audrenCreateSenderBearerLink(seed, programId, "mainnet-beta", 0u, 0uL, nativeMint)
    check(link0.link.startsWith("audb1"))
    val ticketCands = audrenDeriveDefiTicketCandidates(programId, 0u, listOf(ByteArray(32) { 0xAA.toByte() }))
    check(ticketCands.size == 1)

    // Scoped Single-TX View Key (`audtx1...`) verified directly against an 8,256 B LeafPage (zero other TXs revealed!)
    val nativeAsset = audrenDeriveAssetId(nativeMint)
    val sb = audrenSelfBackupSeal(
        wallet.fvkBech32,
        1_500_000_000uL,
        nativeAsset,
        "INV-2026-01".toByteArray(Charsets.UTF_8),
        ByteArray(12) { 0x55 },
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
    check(audrenVerifyTxViewKeyLeafPage(txViewKey, leafPage, null))

    println("[kotlin quickstart] OK — fullAddr=${wallet.fullAddress.take(24)}... fvk=${wallet.fvkBech32.take(14)}... txViewKey=${txViewKey.take(16)}... maspPool=${poolPda.address} card=${card.cardPda} reclaimSig=${reclaimSig.size} B claimLinkLen=${link0.link.length} ticket=${ticketCands[0].ticketPda}")
}
