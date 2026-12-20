use audren_client::disclosure::{
    compute_permission_challenge, generate_mode3_threshold_proof, ImtShardSnapshot,
    PaymentReceipt, PermissionProofVerifier, PermissionReject, PermissionSnapshot,
    ProofPermissionGrant, ProofPermissionRequest, SnapshotKind,
};
use audren_client::trees::compute_forest_snapshot_hash;
use audren_client::AudrenWallet;
use audren_core::{DEFAULT_PROGRAM_ID, LEAF_PAGE_HDR, LEAF_PAGE_SIZE, MAGIC_LEAF};
use audren_prover::{
    derive_asset_id, digest_to_bytes, hash_nullifier, sha256_slices, HostSha256, ImtClient,
    RedundantForestClient,
};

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

    // Mode 1: Scoped Single-TX View Key (`audtx1...`) verified directly against an 8,256 B LeafPage (ZERO viewing keys shared!)
    let receipt = PaymentReceipt::build_with_ref(0, gpos, &alice.owner_pk(), &rho, amount, mint, *b"INV-2026-01");
    assert!(receipt.verify(Some(&digest_to_bytes(&cm))));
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
    assert!(dec.receipt.verify_against_leaf_page(&leaf_page));
    leaf_page[LEAF_PAGE_HDR] ^= 1;
    assert!(!dec.receipt.verify_against_leaf_page(&leaf_page));

    // Mode 2: Separated Watch-Only FullViewingKey (`audfvk1...`, ZERO spend_sk!) + Merchant IVK (`audivk1...`)
    let view_key = alice.read_only_view_key();
    assert_eq!(view_key.owner_pk(), alice.owner_pk());
    assert!(view_key.fvk_bech32().starts_with("audfvk1"));
    assert!(view_key.ivk_bech32().starts_with("audivk1"));

    // Mode 3: Scoped Zero-TX Proof Permission (`>= 10 SOL`, recipient-bound, expiring, single-use!)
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
        pool_pda: [2u8; 32],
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
    let ch = compute_permission_challenge(&grant, &req);
    let verifier_id = sha256_slices(&[b"verifier|", grant.recipient.as_bytes()]);
    let proof = generate_mode3_threshold_proof(
        &grant.program_id,
        grant.epoch,
        &roots,
        &bp,
        &imt,
        in1,
        None,
        grant.min_amount,
        snapshot.slot + 10_000,
        &verifier_id,
        1,
        ch,
        [0x88; 32],
    )
    .expect("generate Mode 3 threshold proof");

    let mut verifier = PermissionProofVerifier::new();
    assert_eq!(
        verifier.verify_presentation(&grant, &req, &proof, &roots, &bp, "other.example", Some("Trading eligibility"), t0 + 1, &snapshot),
        Err(PermissionReject::RecipientMismatch)
    );
    verifier
        .verify_presentation(&grant, &req, &proof, &roots, &bp, "goldman.example", Some("Trading eligibility"), t0 + 1, &snapshot)
        .expect("first presentation MUST pass");
    assert!(
        verifier
            .verify_presentation(&grant, &req, &proof, &roots, &bp, "goldman.example", Some("Trading eligibility"), t0 + 2, &snapshot)
            .is_err()
    );

    println!(
        "[rust institutional_audit] OK — Scoped audtx1… key + Mode 2 viewKey + Mode 3 Proof Permission ({} B proof, 0 Solana txs, wrong-recipient & replay rejected)",
        proof.proof.len()
    );
}
