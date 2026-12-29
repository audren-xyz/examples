use audren_client::disclosure::{
    compute_permission_challenge, generate_mode3_threshold_proof, permission_verifier_id,
    GrantExpectations, ImtShardSnapshot, PaymentReceipt, PermissionProofVerifier, PermissionReject,
    PermissionSnapshot, ProofPermissionGrant, ProofPermissionRequest, SnapshotKind,
    DEFAULT_PERMISSION_SCOPE_ID,
};
use audren_client::pda::masp_pool_pda;
use audren_client::trees::{compute_forest_snapshot_hash, ParsedAssetVault};
use audren_client::AudrenWallet;
use audren_core::{DEFAULT_PROGRAM_ID, LEAF_PAGE_HDR, LEAF_PAGE_SIZE, MAGIC_LEAF, MAGIC_VAULT};
use audren_prover::{
    derive_asset_id, digest_to_bytes, hash_nullifier, sha256_slices, HostSha256, ImtClient,
    RedundantForestClient,
};
use solana_address::Address;

fn main() {
    let alice = AudrenWallet::from_seed(sha256_slices(&[b"ex/audit/alice"]));
    let mint = [0u8; 32]; // Native SOL
    let asset = derive_asset_id(&mint);

    // 1. Shield 15 SOL into the unified Forest
    let amount = 15_000_000_000u64;
    let (rho, cm, _vt, _sb55) = alice
        .seal_self_backup(amount, asset, [0x61; 12])
        .expect("seal self backup");
    let mut forest = RedundantForestClient::new();
    let gpos = forest.append(cm);
    let mut imt = ImtClient::new();
    imt.insert(HostSha256, &sha256_slices(&[b"unrelated-spent-nf"]))
        .expect("insert unrelated nf");

    // Mode 1: Scoped Single-TX View Key (`audtx1...`), ZERO viewing keys shared.
    // A receipt is proof of payment only against a leaf the verifier read from the chain:
    // `is_preimage_consistent` says the receipt is well formed, `verify_on_chain` says the note exists.
    // In production the leaf comes from `trees::verify_leaf_pages`, which authenticates every
    // LeafPage against the MaspPool roots.
    // A note stores a 62-bit asset id, not the mint: the pool's AssetVault for that id names the token.
    // In production, read it at `pda::asset_vault_pda` and check that the Audren program owns it.
    let mut vault_account = vec![0u8; 288];
    vault_account[0..8].copy_from_slice(&MAGIC_VAULT);
    vault_account[12..16].copy_from_slice(&asset[0].0.to_le_bytes());
    vault_account[16..20].copy_from_slice(&asset[1].0.to_le_bytes());
    let vaults = [ParsedAssetVault::parse(&vault_account).expect("parse AssetVault")];
    let receipt = PaymentReceipt::build_with_ref(0, gpos, &alice.owner_pk(), &rho, amount, mint, *b"INV-2026-01");
    assert!(receipt.is_preimage_consistent());
    assert!(receipt.verify_on_chain(&digest_to_bytes(&cm), &vaults));
    // The same note claimed at 100x its amount: perfectly self-consistent, and not on the chain.
    let inflated = PaymentReceipt::build(0, gpos, &alice.owner_pk(), &rho, amount * 100, mint);
    assert!(inflated.is_preimage_consistent() && !inflated.verify_on_chain(&digest_to_bytes(&cm), &vaults));
    let tx_view_key = receipt
        .encode_tx_view_key("mainnet-beta", &DEFAULT_PROGRAM_ID, None)
        .expect("encode audtx1");
    assert!(tx_view_key.starts_with("audtx1"));
    let dec = PaymentReceipt::decode_tx_view_key(&tx_view_key).expect("decode audtx1");
    assert_eq!(dec.receipt.commitment, receipt.commitment);
    let mut leaf_page = vec![0u8; LEAF_PAGE_SIZE];
    leaf_page[0..8].copy_from_slice(&MAGIC_LEAF);
    leaf_page[16..18].copy_from_slice(&1u16.to_le_bytes());
    leaf_page[LEAF_PAGE_HDR..LEAF_PAGE_HDR + 32].copy_from_slice(&dec.receipt.commitment);
    assert!(dec.receipt.verify_against_leaf_page(&leaf_page, &vaults));
    leaf_page[LEAF_PAGE_HDR] ^= 1;
    assert!(!dec.receipt.verify_against_leaf_page(&leaf_page, &vaults));

    // Mode 2: Separated Watch-Only FullViewingKey (`audfvk1...`, ZERO spend_sk!) + Merchant IVK (`audivk1...`)
    let view_key = alice.read_only_view_key();
    assert_eq!(view_key.owner_pk(), alice.owner_pk());
    assert!(view_key.fvk_bech32().starts_with("audfvk1"));
    assert!(view_key.ivk_bech32().starts_with("audivk1"));

    // Mode 3: Scoped Zero-TX Proof Permission (`>= 10 SOL`, recipient-bound, expiring, single-use!)
    // The wallet's note must sit in an ImtShard that already has an on-chain account (created by the
    // first spend into that shard); the relying party checks non-membership against that account.
    let in1 = forest.witness_for(alice.spend_sk(), alice.nk(), rho, amount, asset, gpos);
    let nf1 = digest_to_bytes(&hash_nullifier(&alice.nk(), &rho, gpos));
    let shard1 = nf1[0];
    let roots = forest.forest_roots();
    let bp = forest.forest_base_pos();
    let snapshot = PermissionSnapshot {
        slot: 100,
        epoch: 0,
        forest_seq: forest.state.next_seq,
        forest_hash: compute_forest_snapshot_hash(&roots, &bp),
        imt_shards: vec![ImtShardSnapshot {
            shard_id: shard1,
            next_idx: imt.shards[shard1 as usize].next_idx(),
            root: imt.shards[shard1 as usize].root(),
        }],
    };
    let t0 = 1_780_000_000u64;
    let grant = ProofPermissionGrant {
        grant_id: [0xaa; 32],
        cluster: "mainnet-beta".into(),
        program_id: DEFAULT_PROGRAM_ID,
        pool_pda: *masp_pool_pda(&Address::new_from_array(DEFAULT_PROGRAM_ID), 0).0.as_array(),
        epoch: 0,
        recipient: "goldman.example".into(),
        purpose: "Trading eligibility".into(),
        mint,
        min_amount: 10_000_000_000,
        valid_from_sec: t0,
        valid_until_sec: Some(t0 + 30 * 86_400),
        cadence_sec: 86_400,
        max_uses: Some(30),
        proof_ttl_sec: 300,
        snapshot_kind: SnapshotKind::Live,
        historical_snapshot: None,
        single_use: true,
        revoked_at_sec: None,
    };
    let req = ProofPermissionRequest {
        grant_id: grant.grant_id,
        request_nonce: [0xbb; 32],
        period_index: 0,
        issued_at_sec: t0,
        not_before_sec: t0,
        expires_at_sec: t0 + 300,
        snapshot: snapshot.clone(),
    };
    // Relying party: its own terms decide which grants it accepts. Everything not stated here is the
    // strict default (mainnet-beta, canonical program, epoch 0, live snapshot, single use, <= 1 h proofs).
    let goldman = GrantExpectations {
        purpose: Some("Trading eligibility".into()),
        ..GrantExpectations::new(mint, 10_000_000_000, "goldman.example")
    };
    let mut verifier = PermissionProofVerifier::new();
    verifier.register_grant(grant.clone(), &goldman).expect("grant meets the relying party's terms");
    // The same grant offered to anyone else is refused before any proof is looked at.
    assert_eq!(
        PermissionProofVerifier::new().register_grant(grant.clone(), &GrantExpectations::new(mint, 10_000_000_000, "other.example")),
        Err(PermissionReject::RecipientMismatch)
    );
    assert_eq!(
        PermissionProofVerifier::new().register_grant(grant.clone(), &GrantExpectations::new(mint, 20_000_000_000, "goldman.example")),
        Err(PermissionReject::MinAmountMismatch)
    );
    // The relying party issues the request (fresh nonce, its own times, the pool state it read).
    verifier.register_issued_request(&req).expect("grant is registered");

    // Wallet: prove over the issued request, valid for 600 slots (the grant allows 300 s x 5 slots).
    let current_slot = snapshot.slot + 3; // the relying party's own reading of the chain clock
    let proof = generate_mode3_threshold_proof(
        &grant.program_id,
        grant.epoch,
        &roots,
        &bp,
        &imt,
        in1,
        None,
        grant.min_amount,
        snapshot.slot + 600,
        &permission_verifier_id(&grant.recipient),
        DEFAULT_PERMISSION_SCOPE_ID,
        compute_permission_challenge(&grant, &req),
        [0x88; 32],
    )
    .expect("generate Mode 3 threshold proof");

    // A request the wallet made up itself (its own nonce) is not one the relying party issued.
    let invented = ProofPermissionRequest { request_nonce: [0xcc; 32], ..req.clone() };
    assert_eq!(
        verifier.verify_presentation(&invented, &proof, &roots, &bp, DEFAULT_PERMISSION_SCOPE_ID, t0 + 1, current_slot, &snapshot, &vaults),
        Err(PermissionReject::UnissuedRequest)
    );
    let verdict = verifier
        .verify_presentation(&req, &proof, &roots, &bp, DEFAULT_PERMISSION_SCOPE_ID, t0 + 1, current_slot, &snapshot, &vaults)
        .expect("first presentation MUST pass");
    // Production: insert all of these in one transaction into a table with a unique key BEFORE granting
    // anything. A key that is already there means the proof was used, here or on another server.
    assert_eq!(verdict.use_keys.len(), 3); // this request, this day, use 1 of 30
    assert_eq!(
        verifier.verify_presentation(&req, &proof, &roots, &bp, DEFAULT_PERMISSION_SCOPE_ID, t0 + 2, current_slot, &snapshot, &vaults),
        Err(PermissionReject::AlreadyUsed)
    );

    println!(
        "[rust institutional_audit] OK — Scoped audtx1… key + Mode 2 viewKey + Mode 3 Proof Permission ({} B proof, 0 Solana txs; foreign relying party, invented request & replay rejected)",
        proof.proof.len()
    );
}
