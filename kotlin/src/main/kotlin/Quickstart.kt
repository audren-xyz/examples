import xyz.audren.sdk.*

fun main() {
    val seed = ByteArray(32) { 0x33 }
    val wallet = audrenWalletFromSeed(seed)
    val programId = "AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De"
    val poolPda = audrenPdaMaspPool(programId, 0u)
    val reclaimDest = "11111111111111111111111111111111"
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
    check(audrenCardVerifyReclaim(card.cardId, card.cardPda, card.recoveryRoot, reclaimDest, reclaimSig))
    println("[kotlin quickstart] OK — fullAddr=${wallet.fullAddress.take(24)}... maspPool=${poolPda.address} card=${card.cardPda} reclaimSig=${reclaimSig.size} B")
}
