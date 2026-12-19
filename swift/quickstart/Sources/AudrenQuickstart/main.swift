import Foundation
import AudrenSDK

let seed = Data(repeating: 0x33, count: 32)
let wallet = try audrenWalletFromSeed(masterSeed: seed)
let programId = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt"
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
assert(wallet.fvkBech32.hasPrefix("audfvk1"))
assert(wallet.ivkBech32.hasPrefix("audivk1"))
assert(ok)
print("[swift quickstart] OK — fullAddr=\(wallet.fullAddress.prefix(24))... fvk=\(wallet.fvkBech32.prefix(14))... maspPool=\(poolPda.address) card=\(card.cardPda) reclaimSig=\(reclaimSig.count) B")
