//! Receipts, viewing keys, and a relying party that asks for a proof of holdings on its own terms.

use audren_client::disclosure::{
    compute_permission_challenge, generate_mode3_threshold_proof, permission_verifier_id,
    GrantExpectations, PaymentReceipt, PermissionProofVerifier, PermissionReject,
    PermissionSnapshot, ProofPermissionGrant, ProofPermissionRequest, SnapshotKind,
    DEFAULT_PERMISSION_SCOPE_ID,
};
use audren_client::pda::masp_pool_pda;
use audren_client::trees::{compute_forest_snapshot_hash, imt_snapshot_for, ParsedAssetVault};
use audren_client::{AssetRef, AudrenWallet, ReadOnlyViewKey};
use audren_core::{ASSET_NATIVE_SOL, ASSET_VAULT_SIZE, DEFAULT_PROGRAM_ID, MAGIC_VAULT};
use audren_prover::{
    digest_to_bytes, fill_os_random, hash_nullifier, ImtClient, RedundantForestClient,
};
use solana_address::Address;

fn random() -> [u8; 32] {
    let mut bytes = [0; 32];
    fill_os_random(&mut bytes).expect("the operating system has randomness");
    bytes
}

/// The pool's vault account for SOL. In production, read it at `pda::asset_vault_pda` and check
/// that the Audren program owns it.
fn sol_vault() -> ParsedAssetVault {
    let sol = AssetRef::NATIVE_SOL;
    let mut account = [0; ASSET_VAULT_SIZE];
    account[..8].copy_from_slice(&MAGIC_VAULT);
    account[12..16].copy_from_slice(&sol.id()[0].0.to_le_bytes());
    account[16..20].copy_from_slice(&sol.id()[1].0.to_le_bytes());
    account[20] = ASSET_NATIVE_SOL;
    account[21] = sol.decimals;
    ParsedAssetVault::parse(&account).expect("a SOL vault")
}

fn main() -> Result<(), &'static str> {
    let alice = AudrenWallet::from_seed([0x61; 32]);
    let sol = AssetRef::NATIVE_SOL;
    // A note names its token only by a 62-bit id. The vault says which token that is.
    let vaults = [sol_vault()];

    // Alice owns a note of 15 SOL.
    let amount = 15_000_000_000;
    let (rho, commitment, ..) = alice.seal_self_backup_random(amount, sol.id())?;
    let mut forest = RedundantForestClient::new();
    let position = forest.append(commitment);
    // In production from `trees::verify_leaf_pages`.
    let note_on_chain = digest_to_bytes(&commitment);

    // 1. A receipt shows one payment and nothing else. It proves something only against the note on
    // the chain: a made-up one, for a hundred times the amount, adds up just as well.
    let receipt = PaymentReceipt::build_with_ref(
        0,
        position,
        &alice.owner_pk(),
        &rho,
        amount,
        sol,
        *b"INV-2026-01",
    );
    let shared = receipt.encode_tx_view_key("mainnet-beta", &DEFAULT_PROGRAM_ID, None)?;
    let received = PaymentReceipt::decode_tx_view_key(&shared)
        .ok_or("not a receipt")?
        .receipt;
    assert!(received.verify_on_chain(&note_on_chain, &vaults));
    let made_up = PaymentReceipt::build(0, position, &alice.owner_pk(), &rho, amount * 100, sol);
    assert!(made_up.is_preimage_consistent() && !made_up.verify_on_chain(&note_on_chain, &vaults));

    // 2. A viewing key shows everything, for good, and cannot spend. The text holds a proof that
    // its parts belong together, so the auditor knows that spent notes are not shown as money.
    // Making it takes as long as a payment.
    let auditor = ReadOnlyViewKey::from_bech32(&alice.fvk_bech32()?)?;
    assert_eq!(
        (auditor.owner_pk(), auditor.nk()),
        (alice.owner_pk(), alice.nk())
    );

    // 3. A proof of "at least 10 SOL" hides the balance. Alice grants it to one recipient, for one
    // purpose.
    let nullifier = digest_to_bytes(&hash_nullifier(&alice.nk(), &rho, position));
    let spent = ImtClient::new(); // In production from `reconstruct_imt_from_nf_pages`.
    let (roots, base_pos) = (forest.forest_roots(), forest.forest_base_pos());
    let now = 1_780_000_000;
    let grant = ProofPermissionGrant {
        grant_id: random(),
        cluster: "mainnet-beta".into(),
        program_id: DEFAULT_PROGRAM_ID,
        pool_pda: *masp_pool_pda(&Address::new_from_array(DEFAULT_PROGRAM_ID), 0)
            .0
            .as_array(),
        epoch: 0,
        recipient: "desk.example".into(),
        purpose: "Trading eligibility".into(),
        asset: sol,
        min_amount: 10_000_000_000,
        valid_from_sec: now,
        valid_until_sec: Some(now + 30 * 86_400),
        cadence_sec: 86_400, // Once a day.
        max_uses: Some(30),
        proof_ttl_sec: 300,
        snapshot_kind: SnapshotKind::Live,
        historical_snapshot: None,
        single_use: true,
        revoked_at_sec: None,
    };

    // The desk decides on its own terms which grants it accepts. What it does not state has the
    // strict default: mainnet-beta, the canonical program, a live snapshot, single use, proofs
    // valid for at most an hour.
    let terms = GrantExpectations::new(sol, 10_000_000_000, "desk.example");
    let mut desk = PermissionProofVerifier::new();
    desk.register_grant(grant.clone(), &terms)
        .map_err(|_| "the grant does not meet the terms")?;
    let of_somebody_else = GrantExpectations::new(sol, 10_000_000_000, "other.example");
    assert_eq!(
        PermissionProofVerifier::new().register_grant(grant.clone(), &of_somebody_else),
        Err(PermissionReject::RecipientMismatch)
    );

    // The desk asks, with a nonce of its own and the state of the pool that it read itself. A note
    // is unspent when its nullifier is neither in the tree of its shard nor waiting to go into it.
    let snapshot = PermissionSnapshot {
        slot: 100,
        epoch: 0,
        forest_seq: forest.state.next_seq,
        forest_hash: compute_forest_snapshot_hash(&roots, &base_pos),
        imt_shards: imt_snapshot_for(&spent, &[nullifier]),
    };
    let request = ProofPermissionRequest {
        grant_id: grant.grant_id,
        request_nonce: random(),
        period_index: 0,
        issued_at_sec: now,
        not_before_sec: now,
        expires_at_sec: now + 300,
        snapshot: snapshot.clone(),
    };
    desk.register_issued_request(&request)
        .map_err(|_| "the request does not fit the grant")?;

    // Alice answers.
    let proof = generate_mode3_threshold_proof(
        &grant.program_id,
        grant.epoch,
        &roots,
        &base_pos,
        &spent,
        forest.witness_for(
            alice.spend_sk(),
            alice.nk(),
            rho,
            amount,
            sol.id(),
            position,
        ),
        None,
        grant.min_amount,
        snapshot.slot + 600,
        &permission_verifier_id(&grant.recipient),
        DEFAULT_PERMISSION_SCOPE_ID,
        compute_permission_challenge(&grant, &request),
        random(),
    )
    .ok_or("the note is spent or too small")?;

    // The desk checks. The time and the slot are its own, never the presenter's.
    let mut check = |request: &ProofPermissionRequest| {
        let current_slot = snapshot.slot + 3;
        desk.verify_presentation(
            request,
            &proof,
            &roots,
            &base_pos,
            DEFAULT_PERMISSION_SCOPE_ID,
            now + 1,
            current_slot,
            &snapshot,
            &vaults,
        )
    };
    let not_asked = ProofPermissionRequest {
        request_nonce: random(),
        ..request.clone()
    };
    assert_eq!(check(&not_asked), Err(PermissionReject::UnissuedRequest));
    let verdict = check(&request).map_err(|_| "refused")?;
    // Insert all of these in one transaction into a table with a unique key BEFORE you grant
    // anything. One that is already there means that the proof was used, here or on another server.
    assert_eq!(verdict.use_keys.len(), 3); // This request, this day, use 1 of 30.
    assert_eq!(check(&request), Err(PermissionReject::AlreadyUsed));

    println!(
        "[institutional_audit] OK: receipt {} characters, proof of holdings {} B",
        shared.len(),
        proof.proof.len()
    );
    Ok(())
}
