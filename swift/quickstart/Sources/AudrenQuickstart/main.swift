import AudrenSDK
import Foundation

let programId = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt"
let cluster = "mainnet-beta"
// A token is its mint and its decimals. Native SOL has 32 zero bytes as its mint.
let sol = FfiAsset(mintBytes: Data(repeating: 0, count: 32), decimals: 9)
let solId = try audrenDeriveAssetId(asset: sol)

// 1. Wallets. In an app the seed comes from the keychain.
let seed = Data(repeating: 0x33, count: 32)
let alice = try audrenWalletFromSeed(masterSeed: seed)
let bobSeed = Data(repeating: 0x44, count: 32)
let bob = try audrenWalletFromSeed(masterSeed: bobSeed)

// 2. Pay somebody. `recipient` is what the user typed: a Solana address, `aud1…` or `audpq1…`.
let recipient = bob.fullAddress
var entry: FfiAccount? = nil
if let address = try audrenRecipientDirectoryEntry(recipient: recipient, programId: programId) {
    entry = readAccount(address)
}
// Returns keys only when they are really the recipient's. Never pay to keys from another source.
let bobKeys = try audrenRecipientKeys(recipient: recipient, programId: programId, cluster: cluster, entry: entry)
let payment = try audrenSendFirstContact(
    masterSeed: seed, programId: programId, cluster: cluster, epoch: 0, recipient: bobKeys, amount: 1_250_000_000, assetId: solId,
    invRef11: Data("INV-2026-01".utf8)
)
// The salt goes into the change note. That is how the seed alone finds this payment again.
let change = try audrenSelfBackupSeal(fvk: alice.fvk, amount: 750_000_000, assetId: solId, invRef11: payment.salt11)
expect(change.memo55.count == 55)
let received = try audrenXwingReceive(bobMasterSeed: bobSeed, mail1166: payment.mail1166, onChainCommitment: payment.commitment)
expect(received.amount == 1_250_000_000 && audrenInvRefText(invRef: received.invRef) == "INV-2026-01")

// 3. A Spending Card. Leave the number out for a new Card; the seed finds it again (`audrenFindSpendingCards`).
let terms = FfiCardTerms(
    programId: programId, cluster: cluster, assetKind: 0, mintBytes: sol.mintBytes,
    reclaimDest: "3uWi9x2SRpmjztkpkr2WWeBoVq3exjXG2YfDWLvm8KsQ", inactivitySlots: 216_000
)
let card = try audrenCardDerive(masterSeed: seed, terms: terms)
let tap = FfiCardTap(leafIdx: 0, recipient: "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T", amount: 5_000_000, expirySlot: 500)
let proof = try audrenCardSignTap(masterSeed: seed, cardNumber: card.cardNumber, terms: terms, persistedNextTap: 0, tap: tap)
// Before you send it: store `leafIdx + 1` and the signature durably. A leaf that signs two payments lets others empty the Card.
let storedNextTap = tap.leafIdx + 1
let reused = try? audrenCardSignTap(
    masterSeed: seed, cardNumber: card.cardNumber, terms: terms, persistedNextTap: storedNextTap, tap: tap
)
expect(reused == nil)
expect(try audrenCardVerifyTap(
    cardId: card.cardId, configHash: card.configHash, wotsRoot: card.wotsRoot, tap: tap, proof896: proof
))
// The phone is lost: the seed closes the Card, and its money can only go to `reclaimDest`.
let reclaim = try audrenCardSignReclaim(masterSeed: seed, cardNumber: card.cardNumber, terms: terms)
expect(try audrenCardVerifyReclaim(
    cardId: card.cardId, configHash: card.configHash, recoveryRoot: card.recoveryRoot, reclaimDest: terms.reclaimDest, sig576: reclaim
))

// 4. A claim link: whoever has it has the money. Fund it with the sealed memo, or nobody finds the note.
let link = try audrenCreateSenderBearerLink(
    masterSeed: seed, programId: programId, cluster: cluster, epoch: 0, linkIndex: 0, asset: sol
)
let funding = try audrenSealBearerFundingMemo(bearerSeed: link.bearerSeed, amount: 500_000_000, assetId: solId)
expect(try audrenDecodeBearerLink(link: link.link).ownerPk == link.ownerPk)
expect(funding.commitment != payment.commitment)

// 5. A private swap. These keys are made from the seed, and `defiNonce`, which the open ticket on chain repeats, gives them
//    back: `cancelKey` ends the swap at once. Keep it secret until then.
let swap = try audrenDeriveDefiEphemeral(masterSeed: seed)
let again = try audrenDeriveDefiEphemeral(masterSeed: seed, defiNonce12: swap.defiNonce)
expect(again.cancelKey == swap.cancelKey && again.escrowSalt == swap.escrowSalt)

// 6. A receipt shows one payment and nothing else. It is checked against two accounts that you read from the chain: the page
//    the note is on, and the pool's vault, which says which token the note is in.
let receipt = try audrenEncodeTxViewKey(
    cluster: cluster, programId: programId, epoch: 0, globalPos: 0, amount: 1_250_000_000, asset: sol, ownerPk: bob.ownerPk,
    rho: payment.rho, invRef: Data("INV-2026-01".utf8), txSignature: nil
)
func isPaid(cluster: String?) throws -> Bool {
    try audrenVerifyTxViewKeyLeafPage(
        encoded: receipt, leafPageData: madeUpLeafPage(payment.commitment), assetVaultData: madeUpSolVault(),
        expectedProgramId: nil, expectedCluster: cluster
    )
}
expect(try isPaid(cluster: nil)) // nil = mainnet-beta
expect(try !isPaid(cluster: "devnet"))

// 7. Checking a proof of holdings: state your own terms. What you leave out has the strict default.
let deskTerms = FfiGrantExpectations(asset: sol, minAmount: 1_000_000_000, recipient: "desk.example")
let deskRequest = FfiPermissionRequestTerms(
    requestNonce: Data((0..<32).map { _ in UInt8.random(in: 0...255) }), periodIndex: 0,
    issuedAtSec: 1_780_000_000, notBeforeSec: 1_780_000_000, expiresAtSec: 1_780_000_300
)
func check(_ grant: FfiPermissionGrant, _ presentation: FfiMode3Presentation) throws -> FfiPermissionVerdict {
    // In production `poolData`, `imtShards` and `assetVaultData` are accounts you read, and the time and the slot are your own.
    // When the verdict is ok, store all its `useKeys` under a unique key BEFORE you grant anything.
    try audrenVerifyMode3Presentation(
        expectations: deskTerms, grant: grant, issuedTerms: deskRequest, presentation: presentation, poolData: Data(), imtShards: [],
        assetVaultData: madeUpSolVault(), scopeId: nil, nowSec: 1_780_000_001, currentSlot: 100
    )
}
// This grant is for devnet, where money is free. It is refused before the proof is read.
let devnetGrant = FfiPermissionGrant(
    grantId: Data(repeating: 9, count: 32), cluster: "devnet", programId: programId, epoch: 0, recipient: "desk.example",
    purpose: "Eligibility", asset: sol, minAmount: 1_000_000_000, validFromSec: 1_780_000_000, validUntilSec: nil, cadenceSec: 0,
    maxUses: nil, proofTtlSec: 300, historicalSnapshot: nil, singleUse: true, revokedAtSec: nil
)
let verdict = try check(devnetGrant, emptyPresentation(of: devnetGrant))
expect(!verdict.ok && verdict.code == "ClusterMismatch")

print("[swift quickstart] OK: Card \(card.cardPda), claim link \(link.link.count) characters, receipt \(receipt.count) characters")

/// Stops the example when a result is not the expected one.
func expect(_ isTrue: Bool, line: UInt = #line) {
    precondition(isTrue, "line \(line)")
}

// What the example makes up. In an app all of this comes from an RPC endpoint or from the other side.

/// Reads one account. `nil` when it does not exist.
func readAccount(_ address: String) -> FfiAccount? { nil }

/// The page that holds the first note of the pool.
func madeUpLeafPage(_ commitment: Data) -> Data {
    var page = Data("AUDRLFP2".utf8) + Data(repeating: 0, count: 8_248)
    page[16] = 1
    page.replaceSubrange(64..<96, with: commitment)
    return page
}

func madeUpSolVault() -> Data {
    var vault = Data("AUDRVLT2".utf8) + Data(repeating: 0, count: 280)
    vault.replaceSubrange(12..<20, with: solId)
    vault[21] = sol.decimals
    return vault
}

func emptyPresentation(of grant: FfiPermissionGrant) -> FfiMode3Presentation {
    let none = Data()
    let snapshot = FfiPermissionSnapshot(slot: 1, epoch: 0, forestSeq: 0, forestHash: Data(repeating: 0, count: 32), imtShards: [])
    return FfiMode3Presentation(
        request: FfiPermissionRequest(
            grantId: grant.grantId, requestNonce: deskRequest.requestNonce, periodIndex: 0, issuedAtSec: deskRequest.issuedAtSec,
            notBeforeSec: deskRequest.notBeforeSec, expiresAtSec: deskRequest.expiresAtSec, snapshot: snapshot
        ),
        proof: FfiMode3Proof(
            suiteId: 0, programId: programId, epoch: 0, expiresAtSlot: 0, verifierId: none, scopeId: 1, proof: none, nf1: none, nf2: nil,
            cmSurplus: none, imtShard1: 0, imtNextIdx1: 0, imtWitness1: none, imtShard2: nil, imtNextIdx2: nil, imtWitness2: nil,
            threshold: 0, assetId: none, challenge: none
        )
    )
}
