import xyz.audren.sdk.*

fun main() {
    val seed = ByteArray(32) { 0x33 }
    val wallet = deriveWalletFromSeed(seed)
    val card = deriveSpendingCardFfi(seed, 0uL)
    val programId = "AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De"
    val pda = deriveCardPda(programId, card.lmsRoot, card.lmsI, card.recHash)
    val sig = lmsCardSignPay(
        card.cardSeed,
        card.lmsI,
        0u,
        pda.address,
        "11111111111111111111111111111111",
        "So11111111111111111111111111111111111111112",
        5_000_000uL,
        null,
    )
    check(sig.size == 2496)
    println("[kotlin quickstart] OK — aud1=${wallet.compactAddress.take(24)}... card=${pda.address} lmsSig=${sig.size} B")
}
