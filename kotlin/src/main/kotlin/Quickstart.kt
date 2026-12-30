import java.security.SecureRandom
import xyz.audren.sdk.*

const val PROGRAM_ID = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt"
const val CLUSTER = "mainnet-beta"

// A token is its mint and its decimals. Native SOL has 32 zero bytes as its mint.
val sol = FfiAsset(mintBytes = ByteArray(32), decimals = 9u)
val solId = audrenDeriveAssetId(sol)

fun main() {
    // 1. Wallets. In an app the seed comes from the Android Keystore.
    val seed = ByteArray(32) { 0x33 }
    val alice = audrenWalletFromSeed(seed)
    val bobSeed = ByteArray(32) { 0x44 }
    val bob = audrenWalletFromSeed(bobSeed)

    // 2. Pay somebody. `recipient` is what the user typed: a Solana address, `aud1…` or `audpq1…`.
    val recipient = bob.fullAddress
    val entry = audrenRecipientDirectoryEntry(recipient, PROGRAM_ID)?.let { readAccount(it) }
    // Returns keys only when they are really the recipient's. Never pay to keys from another source.
    val bobKeys = audrenRecipientKeys(recipient, PROGRAM_ID, CLUSTER, entry)
    val invoice = "INV-2026-01".toByteArray()
    val payment = audrenSendFirstContact(
        masterSeed = seed, programId = PROGRAM_ID, cluster = CLUSTER, epoch = 0u, recipient = bobKeys, amount = 1_250_000_000uL,
        assetId = solId, invRef11 = invoice,
    )
    // The salt goes into the change note. That is how the seed alone finds this payment again.
    val change = audrenSelfBackupSeal(fvk = alice.fvk, amount = 750_000_000uL, assetId = solId, invRef11 = payment.salt11)
    check(change.memo55.size == 55)
    val received = audrenXwingReceive(bobSeed, payment.mail1166, payment.commitment)
    check(received.amount == 1_250_000_000uL && audrenInvRefText(received.invRef) == "INV-2026-01")

    // 3. A Spending Card. Leave the number out for a new Card; the seed finds it again (`audrenFindSpendingCards`).
    val terms = FfiCardTerms(
        programId = PROGRAM_ID, cluster = CLUSTER, assetKind = 0u, mintBytes = sol.mintBytes,
        reclaimDest = "3uWi9x2SRpmjztkpkr2WWeBoVq3exjXG2YfDWLvm8KsQ", inactivitySlots = 216_000uL,
    )
    val card = audrenCardDerive(seed, terms)
    val tap = FfiCardTap(leafIdx = 0u, recipient = "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T", amount = 5_000_000uL, expirySlot = 500uL)
    val proof = audrenCardSignTap(seed, card.cardNumber, terms, persistedNextTap = 0u, tap = tap)
    // Before you send it: store `leafIdx + 1` and the signature durably. A leaf that signs two payments lets others empty the Card.
    val storedNextTap = (tap.leafIdx + 1u).toUShort()
    check(runCatching { audrenCardSignTap(seed, card.cardNumber, terms, storedNextTap, tap) }.isFailure)
    check(audrenCardVerifyTap(card.cardId, card.configHash, card.wotsRoot, tap, proof))
    // The phone is lost: the seed closes the Card, and its money can only go to `reclaimDest`.
    val reclaim = audrenCardSignReclaim(seed, card.cardNumber, terms)
    check(audrenCardVerifyReclaim(card.cardId, card.configHash, card.recoveryRoot, terms.reclaimDest, reclaim))

    // 4. A claim link: whoever has it has the money. Fund it with the sealed memo, or nobody finds the note.
    val link = audrenCreateSenderBearerLink(seed, PROGRAM_ID, CLUSTER, epoch = 0u, linkIndex = 0uL, asset = sol)
    val funding = audrenSealBearerFundingMemo(link.bearerSeed, 500_000_000uL, solId)
    check(audrenDecodeBearerLink(link.link).ownerPk.contentEquals(link.ownerPk))
    check(!funding.commitment.contentEquals(payment.commitment))

    // 5. A private swap. These keys are made from the seed, and `defiNonce`, which the open ticket on chain repeats, gives them
    //    back: `cancelKey` ends the swap at once. Keep it secret until then.
    val swap = audrenDeriveDefiEphemeral(seed)
    val again = audrenDeriveDefiEphemeral(seed, swap.defiNonce)
    check(again.cancelKey.contentEquals(swap.cancelKey) && again.escrowSalt.contentEquals(swap.escrowSalt))

    // 6. A receipt shows one payment and nothing else. It is checked against two accounts that you read from the chain: the
    //    page the note is on, and the pool's vault, which says which token the note is in.
    val receipt = audrenEncodeTxViewKey(
        cluster = CLUSTER, programId = PROGRAM_ID, epoch = 0u, globalPos = 0u, amount = 1_250_000_000uL, asset = sol,
        ownerPk = bob.ownerPk, rho = payment.rho, invRef = invoice, txSignature = null,
    )
    fun isPaid(cluster: String?) = audrenVerifyTxViewKeyLeafPage(
        encoded = receipt, leafPageData = madeUpLeafPage(payment.commitment), assetVaultData = madeUpSolVault(),
        expectedProgramId = null, expectedCluster = cluster,
    )
    check(isPaid(cluster = null)) // null = mainnet-beta
    check(!isPaid(cluster = "devnet"))

    // 7. Checking a proof of holdings: state your own terms. What you leave out has the strict default.
    val deskTerms = FfiGrantExpectations(asset = sol, minAmount = 1_000_000_000uL, recipient = "desk.example")
    val deskRequest = FfiPermissionRequestTerms(
        requestNonce = ByteArray(32).also { SecureRandom().nextBytes(it) }, periodIndex = 0uL,
        issuedAtSec = 1_780_000_000uL, notBeforeSec = 1_780_000_000uL, expiresAtSec = 1_780_000_300uL,
    )
    // In production `poolData`, `imtShards` and `assetVaultData` are accounts you read, and the time and the slot are your own.
    // When the verdict is ok, store all its `useKeys` under a unique key BEFORE you grant anything.
    fun verify(grant: FfiPermissionGrant, presentation: FfiMode3Presentation) = audrenVerifyMode3Presentation(
        expectations = deskTerms, grant = grant, issuedTerms = deskRequest, presentation = presentation, poolData = ByteArray(0),
        imtShards = emptyList(), assetVaultData = madeUpSolVault(), scopeId = null, nowSec = 1_780_000_001uL, currentSlot = 100uL,
    )
    // This grant is for devnet, where money is free. It is refused before the proof is read.
    val devnetGrant = FfiPermissionGrant(
        grantId = ByteArray(32) { 9 }, cluster = "devnet", programId = PROGRAM_ID, epoch = 0u, recipient = "desk.example",
        purpose = "Eligibility", asset = sol, minAmount = 1_000_000_000uL, validFromSec = 1_780_000_000uL, validUntilSec = null,
        cadenceSec = 0uL, maxUses = null, proofTtlSec = 300uL, historicalSnapshot = null, singleUse = true, revokedAtSec = null,
    )
    val verdict = verify(devnetGrant, emptyPresentation(devnetGrant, deskRequest))
    check(!verdict.ok && verdict.code == "ClusterMismatch")

    println("[kotlin quickstart] OK: Card ${card.cardPda}, claim link ${link.link.length} characters, receipt ${receipt.length} characters")
}

// What the example makes up. In an app all of this comes from an RPC endpoint or from the other side.

/** Reads one account. `null` when it does not exist. */
fun readAccount(@Suppress("UNUSED_PARAMETER") address: String): FfiAccount? = null

/** The page that holds the first note of the pool. */
fun madeUpLeafPage(commitment: ByteArray): ByteArray {
    val page = "AUDRLFP2".toByteArray().copyOf(8_256)
    page[16] = 1
    commitment.copyInto(page, 64)
    return page
}

fun madeUpSolVault(): ByteArray {
    val vault = "AUDRVLT2".toByteArray().copyOf(288)
    solId.copyInto(vault, 12)
    vault[21] = sol.decimals.toByte()
    return vault
}

fun emptyPresentation(grant: FfiPermissionGrant, terms: FfiPermissionRequestTerms): FfiMode3Presentation {
    val none = ByteArray(0)
    return FfiMode3Presentation(
        request = FfiPermissionRequest(
            grantId = grant.grantId, requestNonce = terms.requestNonce, periodIndex = 0uL, issuedAtSec = terms.issuedAtSec,
            notBeforeSec = terms.notBeforeSec, expiresAtSec = terms.expiresAtSec,
            snapshot = FfiPermissionSnapshot(slot = 1uL, epoch = 0u, forestSeq = 0u, forestHash = ByteArray(32), imtShards = emptyList()),
        ),
        proof = FfiMode3Proof(
            suiteId = 0u, programId = PROGRAM_ID, epoch = 0u, expiresAtSlot = 0uL, verifierId = none, scopeId = 1u, proof = none,
            nf1 = none, nf2 = null, cmSurplus = none, imtShard1 = 0u, imtNextIdx1 = 0u, imtWitness1 = none, imtShard2 = null,
            imtNextIdx2 = null, imtWitness2 = null, threshold = 0uL, assetId = none, challenge = none,
        ),
    )
}
