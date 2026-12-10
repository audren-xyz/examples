import Foundation
import AudrenSDK

// Audren Canonical 6-Building-Block Quickstart (Swift SDK — AudrenSDK).
// Hash-based note ownership, hybrid post-quantum confidentiality for
// supported recipient memos, and classical BLS12-381 spend soundness.

private struct KeyVector: Decodable {
    let seed_hex: String
    let spend_pk_hex: String
    let xwing_pk_hex: String
    let short_address: String
    let full_address: String
}
private struct DefiSessionVector: Decodable {
    let pubkey_b58: String
}
private struct PdaEntry: Decodable {
    let address: String
}
private struct PdaVectors: Decodable {
    let nullifier_hex: String
    let kem_key_hash_hex: String
    let checkpoint_a_global_hex: String
    let checkpoint_sha256_root_hex: String
    let pool: PdaEntry
    let roots: PdaEntry
    let tree: PdaEntry
    let rent_vault: PdaEntry
    let vault_auth: PdaEntry
    let escrow: PdaEntry
    let guardian: PdaEntry
    let vault_guard_wsol: PdaEntry
    let kem_key_registry: PdaEntry
    let root_checkpoint: PdaEntry
}
private struct Poseidon2Vectors: Decodable {
    let asset_id_wsol_hex: String
    let deposit_user_pre_hex: String
}
private struct XWingMemoVectors: Decodable {
    let kem_eseed_hex: String
    let kem_ct_hex: String
    let xwing_memo_entry_hex: String
    let self_memo_entry_hex: String
}
private struct ForestVectors: Decodable {
    let inserted_leaves_hex: [String]
}
private struct ContextAndInstructionVectors: Decodable {
    let transact_private_ctx_hex: String
    let transact_public_ctx_hex: String
    let canary_ctx_hex: String
    let open_page_memo_data_hex: String
    let archive_root_data_hex: String
}
private struct Mode1ReceiptJson: Decodable {
    let protocolVersion: UInt8
    let poolId: UInt32
    let bundleIndex: String
    let slotInBundle: UInt8
    let recipientSpendPkHex: String
    let tweakHex: String
    let effectiveBlindingHex: String
    let stealthOwnerHex: String
    let mint: String
    let amount: String
    let commitmentHex: String
}
private struct Mode1AndMode3Vectors: Decodable {
    let mode1_receipt_json: String
    let mode3_verifier_domain: String
    let mode3_challenge_hex: String
    let mode3_header: String
}
private struct Groth16AbiVectors: Decodable {
    let witness_hex: String
    let prove_seed_hex: String
    let proof_192_hex: String
    let nf0_hex: String
}
private struct ConformanceVectorsV2: Decodable {
    let schema: String
    let alice: KeyVector
    let bob: KeyVector
    let alice_defi_session_0: DefiSessionVector
    let pdas: PdaVectors
    let poseidon2: Poseidon2Vectors
    let xwing_memos: XWingMemoVectors
    let forest: ForestVectors
    let context_and_instructions: ContextAndInstructionVectors
    let modes_1_and_3: Mode1AndMode3Vectors
    let groth16_abi: Groth16AbiVectors
}

private func hexToData(_ hex: String) -> Data {
    var data = Data(capacity: hex.count / 2)
    var idx = hex.startIndex
    while idx < hex.endIndex {
        let next = hex.index(idx, offsetBy: 2)
        data.append(UInt8(hex[idx..<next], radix: 16)!)
        idx = next
    }
    return data
}

private func base58Decode32(_ s: String) -> Data {
    let alphabet = Array("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
    var lut = [Character: Int]()
    for (idx, ch) in alphabet.enumerated() { lut[ch] = idx }
    var bytes: [UInt8] = [0]
    for ch in s {
        var carry = lut[ch]!
        for i in stride(from: bytes.count - 1, through: 0, by: -1) {
            carry += Int(bytes[i]) * 58
            bytes[i] = UInt8(carry & 0xff)
            carry >>= 8
        }
        while carry > 0 {
            bytes.insert(UInt8(carry & 0xff), at: 0)
            carry >>= 8
        }
    }
    let leadingZeros = s.prefix(while: { $0 == "1" }).count
    let stripped = bytes.drop(while: { $0 == 0 })
    let out = Array(repeating: UInt8(0), count: leadingZeros) + stripped
    precondition(out.count <= 32)
    return Data(Array(repeating: UInt8(0), count: 32 - out.count) + out)
}

private func dataToHex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

private let classicTokenProg = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
private let usdcMint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
private let wsolMint = "So11111111111111111111111111111111111111112"
private let rootRingEpoch: UInt8 = 1
private let openPageKindMemo: UInt8 = 3

private let examplesRoot = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .deletingLastPathComponent()
private let specUrl: URL = {
    let fm = FileManager.default
    var candidates: [URL] = []
    if let envDir = ProcessInfo.processInfo.environment["AUDREN_REPO_DIR"], !envDir.isEmpty {
        candidates.append(URL(fileURLWithPath: envDir).appendingPathComponent("spec/test-vectors.json"))
    }
    candidates.append(examplesRoot.appendingPathComponent("spec/test-vectors.json"))
    candidates.append(examplesRoot.deletingLastPathComponent().appendingPathComponent("audren/spec/test-vectors.json"))
    for url in candidates where fm.fileExists(atPath: url.path) {
        return url
    }
    fatalError("Missing spec/test-vectors.json; clone sibling audren repo or set AUDREN_REPO_DIR=/path/to/audren")
}()
private let v = try JSONDecoder().decode(ConformanceVectorsV2.self, from: Data(contentsOf: specUrl))
precondition(v.schema == "audren-test-vectors/v2")

let pid = canonicalProgramId()
let poolId: UInt32 = 0

// 1. KEYS, DUAL ADDRESSES (aud1 / audpq1) & COMPLIANCE
// TEST VECTOR ONLY: never use deterministic seeds in production; use SecRandomCopyBytes.
let aliceSeed = hexToData(v.alice.seed_hex)
let bobSeed = hexToData(v.bob.seed_hex)
let alice = try deriveKeysFromSeed(seed: aliceSeed)
let aliceSub1 = try deriveSubaccountKeys(masterSeed: aliceSeed, index: 1)
let bob = try deriveKeysFromSeed(seed: bobSeed)
let sess0 = try deriveDefiSessionKeypair(seed: aliceSeed, protocolTag: "kamino", sessionNonce: 0)
let aliceFvk = try exportFullViewingKey(seed: aliceSeed)
let bobFvk = try exportFullViewingKey(seed: bobSeed)

precondition(alice.shortAddress == v.alice.short_address)
precondition(alice.fullAddress == v.alice.full_address)
let parsedShort = try decodeAudrenAddress(encoded: alice.shortAddress)
let parsedFull = try decodeAudrenFullAddress(encoded: alice.fullAddress)
precondition(dataToHex(parsedShort.spendPk) == v.alice.spend_pk_hex)
precondition(dataToHex(parsedFull.xwingPk) == v.alice.xwing_pk_hex)
precondition(sess0.pubkeyB58 == v.alice_defi_session_0.pubkey_b58)

print("[1/6 KEYS]")
print("  Program ID    : \(pid) (v\(protocolVersion()))")
print("  Alice aud1    : \(alice.shortAddress)")
print("  Alice audpq1  : \(alice.fullAddress.prefix(24))... (\(alice.fullAddress.count) chars, X-Wing 1,216 B)")
print("  Subaccount #1 : \(aliceSub1.shortAddress)")
print("  DeFi Session 0: \(sess0.pubkeyB58)")
print("  FVK nk        : \(dataToHex(aliceFvk.nk))")

// 2. CANONICAL audren_pq1_* PDAs
let poolPda = try derivePoolPda(programId: pid, poolId: poolId).address
let rootsPda = try deriveRootsPda(programId: pid, poolId: poolId).address
let treePda = try deriveTreePda(programId: pid, poolId: poolId).address
let rentVaultPda = try deriveRentVaultPda(programId: pid, poolId: poolId).address
let vaultAuthPda = try deriveVaultAuthPda(programId: pid, poolId: poolId).address
let escrow5Pda = try deriveEscrowPda(programId: pid, poolId: poolId, shardId: 5).address
let guardianPda = try deriveGuardianPda(programId: pid, poolId: poolId).address
let wsolGuardPda = try deriveVaultGuardPda(programId: pid, poolId: poolId, mint: wsolMint).address
let bobKemHash = hexToData(v.pdas.kem_key_hash_hex)
let kemRegPda = try deriveKemKeyRegistryPda(programId: pid, kemKeyHash: bobKemHash).address
let cpAGlobal = hexToData(v.pdas.checkpoint_a_global_hex)
let cpSha256 = hexToData(v.pdas.checkpoint_sha256_root_hex)
let checkpointPda = try deriveRootCheckpointPda(
    programId: pid,
    poolId: poolId,
    vkId: 0,
    aGlobal48: cpAGlobal,
    sha256Root32: cpSha256
).address

precondition(poolPda == v.pdas.pool.address)
precondition(rootsPda == v.pdas.roots.address)
precondition(treePda == v.pdas.tree.address)
precondition(rentVaultPda == v.pdas.rent_vault.address)
precondition(vaultAuthPda == v.pdas.vault_auth.address)
precondition(escrow5Pda == v.pdas.escrow.address)
precondition(guardianPda == v.pdas.guardian.address)
precondition(wsolGuardPda == v.pdas.vault_guard_wsol.address)
precondition(kemRegPda == v.pdas.kem_key_registry.address)
precondition(checkpointPda == v.pdas.root_checkpoint.address)

print("[2/6 PDAs & LAYOUTS]")
print("  Pool #0 PDA   : \(poolPda)")
print("  Roots PDA     : \(rootsPda)")
print("  Tree PDA      : \(treePda)")
print("  RentVault PDA : \(rentVaultPda)")
print("  Vault Auth    : \(vaultAuthPda)")
print("  Escrow #5 PDA : \(escrow5Pda)")
print("  Guardian PDA  : \(guardianPda)")
print("  WSOL Guard PDA: \(wsolGuardPda)")
print("  KEM Registry  : \(kemRegPda)")
print("  RootCheckpoint: \(checkpointPda)")

// 3. HYBRID PQ X-WING MEMOS, SELF MEMOS & ZERO-INDEXER COMPACT STORE
let eseed = hexToData(v.xwing_memos.kem_eseed_hex)
let xwMemo = try encryptNoteMemoDerandFfi(
    recipientFullAddress: bob.fullAddress,
    amount: 2_500_000,
    mint: wsolMint,
    paymentId: "INV-2026-V2",
    eseed: eseed
)
precondition(dataToHex(xwMemo.memoEntry) == v.xwing_memos.xwing_memo_entry_hex)
precondition(dataToHex(xwMemo.kemCt) == v.xwing_memos.kem_ct_hex)
guard let decXw = try tryDecryptMemoEntryFfi(
    fvk: bobFvk,
    memoEntry: xwMemo.memoEntry,
    kemCt: xwMemo.kemCt,
    isDynamic: false,
    isRefund: false
) else {
    fatalError("Bob FVK X-Wing decrypt failed")
}
precondition(decXw.amount == 2_500_000)

let selfMemoEntry = hexToData(v.xwing_memos.self_memo_entry_hex)
guard let decSelf = try tryDecryptMemoEntryFfi(
    fvk: aliceFvk,
    memoEntry: selfMemoEntry,
    kemCt: nil,
    isDynamic: false,
    isRefund: false
) else {
    fatalError("Alice FVK self-memo decrypt failed")
}
precondition(decSelf.amount == 750_000)

let nfSample = hexToData(v.pdas.nullifier_hex)
let nfPda = try deriveNullifierPda(programId: pid, poolId: poolId, nullifier: nfSample).address
let unwrapPda = try deriveUnwrapPda(programId: pid, poolId: poolId, nf0: nfSample).address
let storeJson = try compactStoreNewJson(poolId: poolId, birthdaySlot: 0)
precondition(!storeJson.isEmpty)

print("[3/6 X-WING MEMOS & COMPACT STORE]")
print("  X-Wing Memo   : \(dataToHex(xwMemo.memoEntry).prefix(16))... (\(xwMemo.memoEntry.count) B + \(xwMemo.kemCt.count) B KEM) -> decrypted \(decXw.amount) lamports (INV-2026-V2)")
print("  Self Memo     : \(dataToHex(selfMemoEntry).prefix(16))... (\(selfMemoEntry.count) B, 0 KEM) -> decrypted \(decSelf.amount) lamports")
print("  Nullifier PDA : \(nfPda)")
print("  Unwrap PDA    : \(unwrapPda)")
print("  CompactStore  : initialized (pool_id=\(poolId), indexer=none)")

// 4. BLS12-381 GROTH16 PROVER & INSTRUCTIONS (0x10..=0x19)
let memos2 = xwMemo.memoEntry + selfMemoEntry
let ctxPriv = try computeTransactCtxHashFfi(params: FfiTransactCtxHashParams(
    programId: pid,
    poolId: poolId,
    vkId: 0,
    outputMask: 0b011,
    kemMask: 0b001,
    assetMode: 0,
    unwrapWsol: false,
    recipientKey: Data(repeating: 0, count: 32),
    relayerFeeKey: Data(repeating: 0, count: 32),
    publicAssetId: Data(repeating: 0, count: 32),
    publicAmountOut: 0,
    relayerFeeAmount: 0,
    memosBytes: memos2
))
precondition(dataToHex(ctxPriv) == v.context_and_instructions.transact_private_ctx_hex)

let wsolAsset = hexToData(v.poseidon2.asset_id_wsol_hex)
let ctxPub = try computeTransactCtxHashFfi(params: FfiTransactCtxHashParams(
    programId: pid,
    poolId: poolId,
    vkId: 0,
    outputMask: 0,
    kemMask: 0,
    assetMode: 1,
    unwrapWsol: true,
    recipientKey: Data(repeating: 0x77, count: 32),
    relayerFeeKey: Data(repeating: 0x88, count: 32),
    publicAssetId: wsolAsset,
    publicAmountOut: 900_000,
    relayerFeeAmount: 10_000,
    memosBytes: Data()
))
precondition(dataToHex(ctxPub) == v.context_and_instructions.transact_public_ctx_hex)

let canaryCtx = try computeSoundnessCanaryCtxFfi(programId: pid, poolId: poolId, vkId: 0)
precondition(dataToHex(canaryCtx) == v.context_and_instructions.canary_ctx_hex)

// Real 192-byte BLS12-381 Groth16 proof via native UniFFI `proveJoinsplitWitnessBytes`
let proved = try proveJoinsplitWitnessBytes(
    witnessBytes: hexToData(v.groth16_abi.witness_hex),
    seed32: hexToData(v.groth16_abi.prove_seed_hex)
)
let proof192 = proved.subdata(in: 0..<192)
let nf0 = proved.subdata(in: 192..<224)
let nf1 = proved.subdata(in: 224..<256)
let cm0 = proved.subdata(in: 256..<288)
let cm1 = proved.subdata(in: 288..<320)
let cm2 = proved.subdata(in: 320..<352)
let bInner = proved.subdata(in: 352..<384)
precondition(dataToHex(proof192) == v.groth16_abi.proof_192_hex)
precondition(dataToHex(nf0) == v.groth16_abi.nf0_hex)

let openIx = try buildOpenPageIx(
    programId: pid,
    payer: sess0.pubkeyB58,
    pageKind: openPageKindMemo,
    poolId: poolId,
    pageSeq: 1,
    maxPayerDeficit: 50_000
)
precondition(dataToHex(openIx.data) == v.context_and_instructions.open_page_memo_data_hex)

let vaultWsolAta = try deriveAta(owner: vaultAuthPda, tokenProgram: classicTokenProg, mint: wsolMint)
let depIx = try buildDepositIx(params: FfiDepositParams(
    programId: pid,
    depositor: sess0.pubkeyB58,
    poolId: poolId,
    mint: wsolMint,
    tokenProgram: classicTokenProg,
    sourceAccount: sess0.pubkeyB58,
    vaultAta: vaultWsolAta,
    amount: 2_500_000,
    userPre: xwMemo.userPre,
    memo106: xwMemo.memoEntry,
    kemCt: xwMemo.kemCt,
    nativeSol: true,
    feeFromAmount: false,
    dynamicMemo: false,
    separateRentPayer: nil,
    bundleSeq: 0,
    subrootSeq: 0,
    memoSeq: 0,
    kemSeq: 0,
    nextBundleSeq: nil,
    nextMemoSeq: nil,
    nextKemSeq: nil,
    hookAccounts: []
))

let regKemIx = try buildRegisterKemKeyIx(
    programId: pid,
    payer: sess0.pubkeyB58,
    xwingPk: bob.xwingPk
)

// Verify the proved witness ctx_hash matches the EXACT Transact withdrawal instruction built below.
let txWithdrawCtx = try computeTransactCtxHashFfi(params: FfiTransactCtxHashParams(
    programId: pid,
    poolId: poolId,
    vkId: 0,
    outputMask: 0,
    kemMask: 0,
    assetMode: 1,
    unwrapWsol: true,
    recipientKey: base58Decode32(sess0.pubkeyB58),
    relayerFeeKey: Data(repeating: 0, count: 32),
    publicAssetId: wsolAsset,
    publicAmountOut: 10_000_000,
    relayerFeeAmount: 0,
    memosBytes: Data()
))
let witnessData = hexToData(v.groth16_abi.witness_hex)
precondition(txWithdrawCtx == witnessData.subdata(in: 1744..<1776))

let txIx = try buildTransactIx(params: FfiTransactParams(
    programId: pid,
    payer: sess0.pubkeyB58,
    poolId: poolId,
    vkId: 0,
    outputMask: 0,
    kemMask: 0,
    rootRingKind: rootRingEpoch,
    rootRingIdx: 0,
    proof192: proof192,
    nf0: nf0,
    nf1: nf1,
    cm0: cm0,
    cm1: cm1,
    cm2: cm2,
    bInner: bInner,
    publicAmountOut: 10_000_000,
    relayerFeeAmount: 0,
    memos: [],
    kemCts: [],
    bundleSeq: 0,
    siblingSeq: 0,
    subrootSeq: 0,
    memoSeq: 0,
    nfPageSeq: 0,
    kemSeq: nil,
    nextBundleSeq: nil,
    nextSiblingSeq: nil,
    nextMemoSeq: nil,
    nextKemSeq: nil,
    nextNfSeq: nil,
    publicMint: wsolMint,
    publicVaultAta: vaultWsolAta,
    publicTokenProgram: classicTokenProg,
    publicRecipient: sess0.pubkeyB58,
    publicRelayerFeeRecipient: "11111111111111111111111111111111",
    publicUnwrapWsol: true,
    hookAccounts: []
))

let archiveIx = try buildArchiveRootIx(
    programId: pid,
    payer: sess0.pubkeyB58,
    poolId: poolId,
    vkId: 0,
    ringKind: rootRingEpoch,
    ringIdx: 0,
    expectedAGlobal: cpAGlobal,
    expectedSha256Root: cpSha256
)
precondition(dataToHex(archiveIx.data) == v.context_and_instructions.archive_root_data_hex)

print("[4/6 BLS12-381 GROTH16 & INSTRUCTIONS]")
print(String(format: "  OpenPage      : %d B (tag=0x%02x, memo page)", openIx.data.count, openIx.data[0]))
print(String(format: "  Deposit       : %d B (tag=0x%02x, native_sol=true, xwing_kem=true)", depIx.data.count, depIx.data[0]))
print(String(format: "  RegisterKemKey: %d B (tag=0x%02x, xwing_pk=1216 B)", regKemIx.data.count, regKemIx.data[0]))
print(String(format: "  Transact      : %d B (tag=0x%02x, ring=%u:0, proof=%d B BLS12-381 Groth16, 1 Tx v1)", txIx.data.count, txIx.data[0], rootRingEpoch, proof192.count))
print(String(format: "  ArchiveRoot   : %d B (tag=0x%02x, dual-root checkpoint)", archiveIx.data.count, archiveIx.data[0]))
print("  ctx_hash priv : \(dataToHex(ctxPriv))")
print("  ctx_hash pub  : \(dataToHex(ctxPub))")
print("  ctx_hash cnry : \(dataToHex(canaryCtx))")

// 5. DISCLOSURE & COMPLIANCE (MODES 1, 2, 3)
private let m1 = try JSONDecoder().decode(Mode1ReceiptJson.self, from: Data(v.modes_1_and_3.mode1_receipt_json.utf8))
precondition(m1.protocolVersion == 2 && m1.poolId == poolId && m1.mint == wsolMint)
let wsolMintBytes = Data([
    0x06, 0x9b, 0x88, 0x57, 0xfe, 0xab, 0x81, 0x84, 0xfb, 0x68, 0x7f, 0x63, 0x46, 0x18, 0xc0, 0x35,
    0xda, 0xc4, 0x39, 0xdc, 0x1a, 0xeb, 0x3b, 0x55, 0x98, 0xa0, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x01,
])
let sd = FfiSelectiveDisclosureProof(
    recipientSpendPk: hexToData(m1.recipientSpendPkHex),
    mint: wsolMintBytes,
    amount: UInt64(m1.amount)!,
    tweak: hexToData(m1.tweakHex),
    effectiveBlinding: hexToData(m1.effectiveBlindingHex),
    stealthOwner: hexToData(m1.stealthOwnerHex),
    commitment: hexToData(m1.commitmentHex),
    bundleIndex: UInt64(m1.bundleIndex)!,
    slotInBundle: m1.slotInBundle
)
let leaf0 = hexToData(v.forest.inserted_leaves_hex[0])
let sdOk = try verifySelectiveDisclosureProof(proof: sd, bundleLeaf: leaf0, siblingRecordOpt: nil)
precondition(sdOk)
let sdTampered = FfiSelectiveDisclosureProof(
    recipientSpendPk: sd.recipientSpendPk,
    mint: sd.mint,
    amount: sd.amount + 1,
    tweak: sd.tweak,
    effectiveBlinding: sd.effectiveBlinding,
    stealthOwner: sd.stealthOwner,
    commitment: sd.commitment,
    bundleIndex: sd.bundleIndex,
    slotInBundle: sd.slotInBundle
)
let sdTamperedOk = try verifySelectiveDisclosureProof(proof: sdTampered, bundleLeaf: leaf0, siblingRecordOpt: nil)
precondition(!sdTamperedOk)

let bpHeader = v.modes_1_and_3.mode3_header
let bpJson = try decodeBalanceProofHeaderFfi(header: bpHeader)
let bpReencoded = try encodeBalanceProofHeaderFfi(proofJson: bpJson)
precondition(bpReencoded == bpHeader)
let bpDomain = v.modes_1_and_3.mode3_verifier_domain
let bpChallenge = try deriveGatewayHoldingsChallengeFfi(verifierDomain: bpDomain, mint: wsolMint, bucketIndex: 0)
precondition(dataToHex(bpChallenge) == v.modes_1_and_3.mode3_challenge_hex)
let bpExp = FfiBalanceProofExpectation(
    programId: pid,
    poolId: 0,
    expectedVkId: 0,
    mint: wsolMint,
    minThreshold: 10_000_000,
    verifierDomain: bpDomain,
    challenge: bpChallenge,
    nowUnixOverride: 1_800_000_000,
    checkExpiry: true,
    requireExpiry: true,
    allowRetiredVkCheckpoints: false,
    maxSubProofs: 8
)
let bpSummary = try verifyThresholdBalanceProofCryptoFfi(proofJson: bpJson, expectation: bpExp)
let bpRpc = try balanceProofRpcAccountsFfi(proofJson: bpJson, expectation: bpExp)
precondition(bpRpc.rootsPda == rootsPda)
precondition(bpRpc.nullifierPdas.count == 1)

print("[5/6 DISCLOSURE & COMPLIANCE]")
print("  Mode 1 proof  : verified against canonical test-vector bundle leaf (tampered rejected)")
print("  Mode 2 FVK    : read-only (spend_pk + nk + xwing_seed, zero spend authority)")
print("  Mode 3 proof  : offline BLS12-381 ZK >= \(bpSummary.provenThreshold) lamports verified (header \(bpHeader.count) B, \(bpRpc.nullifierPdas.count) nullifier)")

// 6. GATEWAY & ESCROW CPI
let escrowUsdcAta = try deriveAta(owner: escrow5Pda, tokenProgram: classicTokenProg, mint: usdcMint)
let escrowWsolAta = try deriveAta(owner: escrow5Pda, tokenProgram: classicTokenProg, mint: wsolMint)

print("[6/6 GATEWAY & ESCROW CPI]")
print("  Default gateway : \(defaultGatewayUrl())")
print("  Escrow #5 ATAs: usdc=\(escrowUsdcAta), wsol=\(escrowWsolAta)")
print("  Excluded DEXes: \(jupiterCpiExcludedDexes().joined(separator: ","))")
