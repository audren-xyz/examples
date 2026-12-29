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

// Card tap: the signing randomness is derived from the seed and the message, so a retry of the same
// payment is byte-identical. `persistedNextTap` is the wallet's own durable counter: store
// `leafIdx + 1` BEFORE releasing a signature, and a leaf below the counter is never signed again.
let merchant = "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T"
func signTap(_ persistedNextTap: UInt16, _ leafIdx: UInt16, _ amount: UInt64) throws -> Data {
    try audrenCardSignTap(
        programId: programId, masterSeed: seed, cardNonce: 0, assetKind: 0, mintBytes: nativeMint,
        reclaimDest: reclaimDest, inactivitySlots: 216_000, persistedNextTap: persistedNextTap, leafIdx: leafIdx,
        recipient: merchant, relayer: nil, amount: amount, fee: 0, flags: 0, expirySlot: 500
    )
}
let tapSig = try signTap(0, 0, 5_000_000)
assert(tapSig.count == 896)
let tapRetry = try signTap(0, 0, 5_000_000)
assert(tapRetry == tapSig)
let reusedLeaf = try? signTap(1, 0, 9_000_000)
assert(reusedLeaf == nil)
// The tap landed only when the on-chain card's `accountNextTap` equals `leafIdx + 1` (here: 1).
// A higher value means a different tap landed; a closed card is no evidence of payment.

// Seed-scoped Claim Link + own DeFi escrow tickets matched locally among ALL program tickets
let link0 = try audrenCreateSenderBearerLink(
    masterSeed: seed,
    programId: programId,
    cluster: "mainnet-beta",
    epoch: 0,
    linkIndex: 0,
    mintBytes: nativeMint
)
assert(link0.link.hasPrefix("audb1"))
let constants = audrenProtocolConstants()
func ticketAccount(_ nf1: Data) -> Data {
    var d = Data(repeating: 0, count: Int(constants.defiTicketSize))
    d.replaceSubrange(0..<8, with: Data("AUDRTKT1".utf8))
    d.replaceSubrange(56..<88, with: nf1)
    return d
}
let ownNullifier = Data(repeating: 0xAA, count: 32)
// `ticketAccounts`: every DefiTicket account of the program (one getProgramAccounts by size);
// `ownNullifiers`: the nullifiers of the wallet's recovered notes. Nothing wallet-specific is queried.
let ownTickets = try audrenMatchDefiTickets(
    programId: programId,
    epoch: 0,
    ticketAccounts: [ticketAccount(Data(repeating: 0xBB, count: 32)), ticketAccount(ownNullifier)],
    ownNullifiers: [ownNullifier]
)
assert(ownTickets.count == 1)

// Scoped Single-TX View Key (`audtx1...`) verified directly against an 8,256 B LeafPage (zero other TXs revealed!)
let nativeAsset = try audrenDeriveAssetId(mintBytes: nativeMint)
let sb = try audrenSelfBackupSeal(
    fvkBech32: wallet.fvkBech32,
    amount: 1_500_000_000,
    assetId: nativeAsset,
    invRef11: Data("INV-2026-01".utf8),
    nonce12: nil // fresh OS randomness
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
// The verifier names the program and cluster it read the page from (nil = canonical program, mainnet-beta).
// One page is as trustworthy as the RPC endpoint that served it; `audrenVerifySelectiveDisclosureBundle`
// authenticates every LeafPage against the MaspPool roots.
// A note stores a 62-bit asset id, not the mint: the pool's AssetVault account for that id names the token.
var assetVault = Data(repeating: 0, count: 288)
assetVault.replaceSubrange(0..<8, with: Data("AUDRVLT1".utf8))
assetVault.replaceSubrange(12..<20, with: nativeAsset)
let txLeafOk = try audrenVerifyTxViewKeyLeafPage(
    encoded: txViewKey, leafPageData: leafPage, assetVaultData: assetVault, expectedProgramId: nil, expectedCluster: nil
)
assert(txLeafOk)
let acceptedAsDevnet = try audrenVerifyTxViewKeyLeafPage(
    encoded: txViewKey, leafPageData: leafPage, assetVaultData: assetVault, expectedProgramId: nil, expectedCluster: "devnet"
)
assert(!acceptedAsDevnet)

// Wallet sync: a failed ledger read names its cause by error case. Read again only when either MaspPool
// or PoolConfig bytes changed since they were read (a deposit, spend, or history catch-up landed mid-read),
// at most 4 attempts in total; when neither changed, the same read cannot succeed. After a successful
// `audrenGmaRecoverWallet`, store `result.floors` per (cluster, program, epoch) and pass it back as
// `FfiLedgerAccounts.floors`.
func shouldReadAgain(
    _ error: Error,
    poolAtRead: Data,
    poolNow: Data,
    cfgAtRead: Data,
    cfgNow: Data,
    attempt: Int
) -> Bool {
    guard attempt < 4, (poolNow != poolAtRead || cfgNow != cfgAtRead) else { return false }
    switch error {
    case AudrenFfiError.InconsistentSnapshot, AudrenFfiError.StaleSnapshot, AudrenFfiError.MalformedAccount:
        return true
    default:
        return false
    }
}
do {
    _ = try audrenPlanLedgerFetch(poolData: Data(), cfgData: Data())
    assertionFailure("an empty account is not a MaspPool")
} catch let error as AudrenFfiError {
    guard case .MalformedAccount = error else { fatalError("expected MalformedAccount, got \(error)") }
    assert(!shouldReadAgain(error, poolAtRead: Data(), poolNow: Data(), cfgAtRead: Data(), cfgNow: Data(), attempt: 1))
    assert(shouldReadAgain(error, poolAtRead: Data(), poolNow: Data([1]), cfgAtRead: Data(), cfgNow: Data(), attempt: 1))
    assert(shouldReadAgain(error, poolAtRead: Data(), poolNow: Data(), cfgAtRead: Data(), cfgNow: Data([1]), attempt: 1))
    assert(!shouldReadAgain(error, poolAtRead: Data(), poolNow: Data([1]), cfgAtRead: Data(), cfgNow: Data(), attempt: 4))
}

// Relying party (Mode 3): state your own terms; a grant that differs is refused before any proof is read.
// Unstated terms are the strict defaults: mainnet-beta, canonical program, epoch 0, live snapshot,
// single-use requests, proofs valid for at most one hour.
let desk = FfiGrantExpectations(mintBytes: nativeMint, minAmount: 1_000_000_000, recipient: "desk.example")
let devnetGrant = FfiPermissionGrant(
    grantId: Data(repeating: 9, count: 32), cluster: "devnet", programId: programId, epoch: 0,
    recipient: "desk.example", purpose: "Eligibility", mintBytes: nativeMint, minAmount: 1_000_000_000,
    validFromSec: 0, validUntilSec: nil, cadenceSec: 0, maxUses: nil, proofTtlSec: 300,
    historicalSnapshot: nil, singleUse: true, revokedAtSec: nil
)
let issued = FfiPermissionRequestTerms(
    requestNonce: Data((0..<32).map { _ in UInt8.random(in: 0...255) }), periodIndex: 0,
    issuedAtSec: 0, notBeforeSec: 0, expiresAtSec: 300
)
let fromWallet = FfiMode3Presentation(
    request: FfiPermissionRequest(
        grantId: devnetGrant.grantId, requestNonce: issued.requestNonce, periodIndex: 0, issuedAtSec: 0,
        notBeforeSec: 0, expiresAtSec: 300,
        snapshot: FfiPermissionSnapshot(slot: 1, epoch: 0, forestSeq: 0, forestHash: nativeMint, imtShards: [])
    ),
    proof: FfiMode3Proof(
        suiteId: 0, programId: programId, epoch: 0, expiresAtSlot: 0, verifierId: Data(), scopeId: 1, proof: Data(),
        nf1: Data(), nf2: nil, cmSurplus: Data(), imtShard1: 0, imtNextIdx1: 0, imtWitness1: Data(),
        imtShard2: nil, imtNextIdx2: nil, imtWitness2: nil, threshold: 0, assetId: Data(), challenge: Data()
    )
)
// When a verdict is ok, store all its `useKeys` in one transaction under a unique key BEFORE granting anything.
let verdict = try audrenVerifyMode3Presentation(
    expectations: desk, grant: devnetGrant, issuedTerms: issued, presentation: fromWallet,
    poolData: Data(), imtShards: [], assetVaultData: assetVault, scopeId: nil, nowSec: 1, currentSlot: 1
)
assert(!verdict.ok && verdict.code == "ClusterMismatch")

print("[swift quickstart] OK — fullAddr=\(wallet.fullAddress.prefix(24))... fvk=\(wallet.fvkBech32.prefix(14))... txViewKey=\(txViewKey.prefix(16))... maspPool=\(poolPda.address) card=\(card.cardPda) reclaimSig=\(reclaimSig.count) B claimLinkLen=\(link0.link.count) ticket=\(ownTickets[0].ticketPda) tapSig=\(tapSig.count) B mode3=\(verdict.code ?? "ok")")
