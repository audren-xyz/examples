import Foundation
import AudrenSDK

let seed = Data(repeating: 0x33, count: 32)
let wallet = try audrenWalletFromSeed(masterSeed: seed)
let programId = "AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De"
let poolPda = try audrenPdaMaspPool(programId: programId, epoch: 0)
let reclaimDest = "11111111111111111111111111111111"
let nativeMint = Data(repeating: 0, count: 32)

let card = try audrenCardDerive(
    programId: programId,
    masterSeed: seed,
    cardNonce: 0,
    assetKind: 0,
    mintBytes: nativeMint,
    reclaimDest: reclaimDest,
    inactivitySlots: 216_000
)
let reclaimSig = try audrenCardSignReclaim(
    programId: programId,
    masterSeed: seed,
    cardNonce: 0,
    assetKind: 0,
    mintBytes: nativeMint,
    reclaimDest: reclaimDest,
    inactivitySlots: 216_000
)
assert(reclaimSig.count == 576)
let ok = try audrenCardVerifyReclaim(
    cardId: card.cardId,
    cardPda: card.cardPda,
    recoveryRoot: card.recoveryRoot,
    reclaimDest: reclaimDest,
    sig576: reclaimSig
)
assert(ok)
print("[swift quickstart] OK — fullAddr=\(wallet.fullAddress.prefix(24))... maspPool=\(poolPda.address) card=\(card.cardPda) reclaimSig=\(reclaimSig.count) B")
