import Foundation
import AudrenSDK

let seed = Data(repeating: 0x33, count: 32)
let wallet = try deriveWalletFromSeed(masterSeed: seed)
let card = try deriveSpendingCardFfi(masterSeed: seed, cardNonce: 0)
let programId = "AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De"
let pda = try deriveCardPda(programId: programId, lmsRoot: card.lmsRoot, lmsI: card.lmsI, recHash: card.recHash)
let sig = try lmsCardSignPay(
    cardSeed: card.cardSeed,
    lmsI: card.lmsI,
    q: 0,
    cardPdaB58: pda.address,
    cardAtaB58: "11111111111111111111111111111111",
    dstAtaB58: "So11111111111111111111111111111111111111112",
    amount: 5_000_000,
    nonceCOpt: nil
)
assert(sig.count == 2496)
print("[swift quickstart] OK — aud1=\(wallet.compactAddress.prefix(24))... card=\(pda.address) lmsSig=\(sig.count) B")
