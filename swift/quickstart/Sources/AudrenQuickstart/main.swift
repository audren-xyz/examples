import Foundation
import AudrenSDK

let seed = Data(repeating: 0x33, count: 32)
let wallet = try audrenWalletFromSeed(masterSeed: seed)
let programId = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt"
let poolPda = try audrenPdaMaspPool(programId: programId, epoch: 0)
let reclaimDest = "3uWi9x2SRpmjztkpkr2WWeBoVq3exjXG2YfDWLvm8KsQ"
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

// Seed-scoped Claim Link + DeFi escrow ticket candidate derivation for mobile portfolio recovery
let link0 = try audrenCreateSenderBearerLink(
    masterSeed: seed,
    programId: programId,
    cluster: "mainnet-beta",
    epoch: 0,
    linkIndex: 0,
    mintBytes: nativeMint
)
assert(link0.link.hasPrefix("audb1"))
let ticketCands = try audrenDeriveDefiTicketCandidates(
    programId: programId,
    epoch: 0,
    spentNullifiers: [Data(repeating: 0xAA, count: 32)]
)
assert(ticketCands.count == 1)

// Scoped Single-TX View Key (`audtx1...`) verified directly against an 8,256 B LeafPage (zero other TXs revealed!)
let nativeAsset = try audrenDeriveAssetId(mintBytes: nativeMint)
let sb = try audrenSelfBackupSeal(
    fvkBech32: wallet.fvkBech32,
    amount: 1_500_000_000,
    assetId: nativeAsset,
    invRef11: Data("INV-2026-01".utf8),
    nonce12: Data(repeating: 0x55, count: 12)
)
let txViewKey = try audrenEncodeTxViewKey(
    cluster: "mainnet-beta",
    programId: programId,
    epoch: 0,
    globalPos: 0,
    amount: 1_500_000_000,
    mintBytes: nativeMint,
    ownerPk: wallet.ownerPk,
    rho: sb.rho,
    invRef: Data("INV-2026-01".utf8),
    txSignature: nil
)
assert(txViewKey.hasPrefix("audtx1"))
let decTx = try audrenDecodeTxViewKey(encoded: txViewKey)
var leafPage = Data(repeating: 0, count: 8_256)
leafPage.replaceSubrange(0..<8, with: Data("AUDRLFP1".utf8))
leafPage[16] = 1
leafPage.replaceSubrange(64..<96, with: decTx.commitment)
let txLeafOk = try audrenVerifyTxViewKeyLeafPage(encoded: txViewKey, leafPageData: leafPage, expectedProgramId: nil)
assert(txLeafOk)

print("[swift quickstart] OK — fullAddr=\(wallet.fullAddress.prefix(24))... fvk=\(wallet.fvkBech32.prefix(14))... txViewKey=\(txViewKey.prefix(16))... maspPool=\(poolPda.address) card=\(card.cardPda) reclaimSig=\(reclaimSig.count) B claimLinkLen=\(link0.link.count) ticket=\(ticketCands[0].ticketPda)")
