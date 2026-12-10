//! Audren Example — Mode 1 Selective Disclosure, Mode 2 Read-Only FullViewingKey Audit,
//! and Mode 3 Live Zero-Knowledge Proof of Holdings & Threshold Proofs (`audren-balance-proof/v2`).
//!
//! Hash-based note ownership, hybrid post-quantum confidentiality for
//! supported recipient memos, and classical BLS12-381 spend soundness.
//!
//! Privacy boundary for Mode 3:
//! Live unspentness checks each backing note's 0-byte `NullifierPDA` (`owner == AUDREN_PROGRAM_ID`)
//! on Solana, disclosing those nullifier(s) to the verifier (who can observe when that specific
//! note is later spent on-chain, or correlate two colluding verifiers given proofs for the same
//! unspent note). Rotating the note via a private `Transact` self-transfer isolates future spends.

use audren_client::{
    audren_circuits::{
        merkle::RedundantForest,
        note::{
            compute_deposit_bundle, compute_deposit_user_pre, compute_note_commitment,
            compute_real_nullifier, derive_asset_id, derive_stealth_owner,
        },
        poseidon::{fr_from_be_bytes_strict, fr_to_be_bytes},
        solana_export::compute_a_global_compressed,
    },
    audren_core::{
        instruction::{BUNDLE_KIND_DEPOSIT, VK_ID_DEFAULT},
        layout::{
            GlobalRootHistory, MEMO_PAYMENT_ID_LEN, ROOTS_MAGIC, ROOT_HISTORY_LEN, RT_OFF_BUMP,
            RT_OFF_EPOCH_COUNT, RT_OFF_EPOCH_CURSOR, RT_OFF_EPOCH_INTERVAL, RT_OFF_EPOCH_RING,
            RT_OFF_LATEST_SHA256_ROOT, RT_OFF_LATEST_SLOT, RT_OFF_MAGIC, RT_OFF_POOL_ID,
            RT_OFF_SLOT_COUNT, RT_OFF_SLOT_CURSOR, RT_OFF_SLOT_RING, RT_OFF_STABLE_EPOCH_ID,
            RT_OFF_STABLE_SLOT, RT_OFF_VERSION, RT_OFF_VK_ID, TREE_MAGIC, TREE_STATE_LEN,
            TR_OFF_BUMP, TR_OFF_DIGITS, TR_OFF_LIVE_PEAKS, TR_OFF_MAGIC, TR_OFF_NEXT_BUNDLE,
            TR_OFF_NEXT_MEMO, TR_OFF_POOL_ID, TR_OFF_RENT_BUMP, TR_OFF_STABLE_BUNDLE_INDEX,
            TR_OFF_STABLE_DIGITS, TR_OFF_STABLE_EPOCH_ID, TR_OFF_STABLE_PEAKS, TR_OFF_VERSION,
        },
        AUDREN_PROGRAM_ID, DEFAULT_ROOT_EPOCH_INTERVAL, PROTOCOL_VERSION, WSOL_MINT,
    },
    balance_proof::{
        decode_balance_proof_header, derive_balance_proof_rpc_accounts,
        derive_gateway_holdings_challenge, encode_balance_proof_header,
        prove_threshold_balance_from_store_with_rng, verify_balance_proof_on_chain_state,
        verify_threshold_balance_proof_crypto, BalanceProofVerifyExpectation,
    },
    keys::{
        encrypt_self_note_memo_with_payment_id, try_decrypt_memo_entry, AudrenKeys,
        SelectiveDisclosureProof,
    },
    prover::AudrenProver,
    store::{CompactWalletStore, OwnedNote},
};
use rand::{rngs::StdRng, RngCore, SeedableRng};

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn fr_from_u64(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..32].copy_from_slice(&v.to_be_bytes());
    out
}

fn build_mock_tree_and_roots(
    prover: &AudrenProver,
    bundle_leaves_be: &[[u8; 32]],
    latest_slot: u64,
) -> (Vec<u8>, Vec<u8>) {
    let mut forest = RedundantForest::new();
    for leaf_be in bundle_leaves_be {
        let leaf_fr = fr_from_be_bytes_strict(leaf_be).unwrap();
        forest.append(leaf_fr).unwrap();
    }
    let a_global = compute_a_global_compressed(&prover.vk, &forest.peaks);
    let sha256_root = [0xAAu8; 32];
    let n = bundle_leaves_be.len() as u64;
    let epoch_id = latest_slot / DEFAULT_ROOT_EPOCH_INTERVAL;

    // 4,816 B TreeState
    let mut tree_buf = vec![0u8; TREE_STATE_LEN];
    tree_buf[TR_OFF_MAGIC..TR_OFF_MAGIC + 8].copy_from_slice(&TREE_MAGIC);
    tree_buf[TR_OFF_VERSION] = PROTOCOL_VERSION;
    tree_buf[TR_OFF_BUMP] = 255;
    tree_buf[TR_OFF_RENT_BUMP] = 254;
    tree_buf[TR_OFF_POOL_ID..TR_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
    tree_buf[TR_OFF_NEXT_BUNDLE..TR_OFF_NEXT_BUNDLE + 8].copy_from_slice(&n.to_le_bytes());
    tree_buf[TR_OFF_NEXT_MEMO..TR_OFF_NEXT_MEMO + 8].copy_from_slice(&n.to_le_bytes());
    tree_buf[TR_OFF_STABLE_EPOCH_ID..TR_OFF_STABLE_EPOCH_ID + 8]
        .copy_from_slice(&epoch_id.to_le_bytes());
    tree_buf[TR_OFF_STABLE_BUNDLE_INDEX..TR_OFF_STABLE_BUNDLE_INDEX + 8]
        .copy_from_slice(&n.to_le_bytes());
    tree_buf[TR_OFF_DIGITS..TR_OFF_DIGITS + forest.digits.len()].copy_from_slice(&forest.digits);
    tree_buf[TR_OFF_STABLE_DIGITS..TR_OFF_STABLE_DIGITS + forest.digits.len()]
        .copy_from_slice(&forest.digits);
    for (i, peak) in forest.peaks.iter().enumerate() {
        let pb = fr_to_be_bytes(peak);
        tree_buf[TR_OFF_LIVE_PEAKS + i * 32..TR_OFF_LIVE_PEAKS + (i + 1) * 32].copy_from_slice(&pb);
        tree_buf[TR_OFF_STABLE_PEAKS + i * 32..TR_OFF_STABLE_PEAKS + (i + 1) * 32]
            .copy_from_slice(&pb);
    }

    // 10,144 B GlobalRootHistory
    let mut rh_buf = vec![0u8; ROOT_HISTORY_LEN];
    rh_buf[RT_OFF_MAGIC..RT_OFF_MAGIC + 8].copy_from_slice(&ROOTS_MAGIC);
    rh_buf[RT_OFF_VERSION] = PROTOCOL_VERSION;
    rh_buf[RT_OFF_BUMP] = 254;
    rh_buf[RT_OFF_VK_ID] = VK_ID_DEFAULT;
    rh_buf[RT_OFF_POOL_ID..RT_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
    rh_buf[RT_OFF_SLOT_CURSOR..RT_OFF_SLOT_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
    rh_buf[RT_OFF_EPOCH_CURSOR..RT_OFF_EPOCH_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
    rh_buf[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
    rh_buf[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
    rh_buf[RT_OFF_LATEST_SLOT..RT_OFF_LATEST_SLOT + 8].copy_from_slice(&latest_slot.to_le_bytes());
    rh_buf[RT_OFF_STABLE_EPOCH_ID..RT_OFF_STABLE_EPOCH_ID + 8]
        .copy_from_slice(&epoch_id.to_le_bytes());
    rh_buf[RT_OFF_STABLE_SLOT..RT_OFF_STABLE_SLOT + 8].copy_from_slice(&latest_slot.to_le_bytes());
    rh_buf[RT_OFF_EPOCH_INTERVAL..RT_OFF_EPOCH_INTERVAL + 8]
        .copy_from_slice(&DEFAULT_ROOT_EPOCH_INTERVAL.to_le_bytes());
    rh_buf[RT_OFF_LATEST_SHA256_ROOT..RT_OFF_LATEST_SHA256_ROOT + 32]
        .copy_from_slice(&sha256_root);
    // Slot entry 0: a_global(48) | slot(8)
    rh_buf[RT_OFF_SLOT_RING..RT_OFF_SLOT_RING + 48].copy_from_slice(&a_global);
    rh_buf[RT_OFF_SLOT_RING + 48..RT_OFF_SLOT_RING + 56].copy_from_slice(&latest_slot.to_le_bytes());
    // Epoch entry 0: a_global(48) | sha256_root(32) | slot(8) | reserved(8 zero bytes)
    rh_buf[RT_OFF_EPOCH_RING..RT_OFF_EPOCH_RING + 48].copy_from_slice(&a_global);
    rh_buf[RT_OFF_EPOCH_RING + 48..RT_OFF_EPOCH_RING + 80].copy_from_slice(&sha256_root);
    rh_buf[RT_OFF_EPOCH_RING + 80..RT_OFF_EPOCH_RING + 88]
        .copy_from_slice(&latest_slot.to_le_bytes());
    rh_buf[RT_OFF_EPOCH_RING + 88..RT_OFF_EPOCH_RING + 96].copy_from_slice(&0u64.to_le_bytes());
    let decoded_roots = GlobalRootHistory::decode(&rh_buf).expect("decode GlobalRootHistory");
    assert_eq!(decoded_roots.epoch_ring[0].slot, latest_slot);

    (tree_buf, rh_buf)
}

fn main() {
    // OFFLINE DEMO ONLY: deterministic seed reproduces this demo cleanly.
    // Production wallets MUST use `rand::rngs::OsRng` (`prove_threshold_balance_from_store_os_rng`).
    let mut rng = StdRng::seed_from_u64(0x4155_4452_454E_0002);
    let mut treasury_seed = [0u8; 32];
    rng.fill_bytes(&mut treasury_seed);

    let treasury = AudrenKeys::from_seed(&treasury_seed).expect("treasury keys");
    let treasury_spend_pk_fr = treasury.spend_pk_fr().expect("spend_pk fr");
    let treasury_nk_fr = treasury.nk_fr().expect("nk fr");
    let fvk = treasury.full_viewing_key();
    let amount = 250_000_000u64;
    let invoice_id: [u8; MEMO_PAYMENT_ID_LEN] = *b"INV-2026-00042";
    let enc = encrypt_self_note_memo_with_payment_id(&fvk, amount, &WSOL_MINT, &invoice_id, &mut rng)
        .expect("self-memo encrypt");
    let dec = try_decrypt_memo_entry(&fvk, &enc.memo_entry, None, false, false)
        .expect("FVK decrypts inbound self-memo");
    assert_eq!(dec.amount, amount);
    assert_eq!(dec.payment_id, invoice_id);

    let asset_id = derive_asset_id(&WSOL_MINT);
    let stealth = fr_from_be_bytes_strict(&enc.stealth_owner).unwrap();
    let blinding = fr_from_be_bytes_strict(&enc.blinding).unwrap();
    let cm_fr = compute_note_commitment(stealth, asset_id, amount, blinding);
    let cm_be = fr_to_be_bytes(&cm_fr);
    let user_pre = compute_deposit_user_pre(stealth, blinding);
    let bundle_leaf_fr = compute_deposit_bundle(user_pre, asset_id, amount, 42);
    let bundle_leaf_be = fr_to_be_bytes(&bundle_leaf_fr);
    let nf_fr = compute_real_nullifier(treasury_nk_fr, bundle_leaf_fr, 0);
    let nf_be = fr_to_be_bytes(&nf_fr);

    println!("=== Audren Institutional Audit, Selective Disclosure & Mode 3 Holdings Proof ===");
    println!(
        "Mode 2 FVK (read-only): nk={}... (0 spend capability)",
        &to_hex(&fvk.nk)[..16]
    );
    println!(
        "Mode 2 Inbound Note   : {} lamports | payment_id={} | cm={}...",
        dec.amount,
        std::str::from_utf8(&dec.payment_id).unwrap(),
        &to_hex(&cm_be)[..16]
    );
    println!(
        "Mode 2 Outbound Track : nf={}... (matched against NullifierPage)",
        &to_hex(&nf_be)[..16]
    );

    let mut receipt = SelectiveDisclosureProof {
        recipient_spend_pk: treasury.spend_pk,
        mint: WSOL_MINT,
        amount,
        tweak: *enc.tweak,
        effective_blinding: *enc.blinding,
        stealth_owner: enc.stealth_owner,
        commitment: cm_be,
        bundle_index: 42,
        slot_in_bundle: 0,
    };
    assert!(
        receipt.verify_against_onchain_bundle(&bundle_leaf_be, None),
        "genuine receipt must pass"
    );
    println!("Mode 1 Genuine Receipt: VALID (reveals only bundle #42, 0 unrelated history)");

    receipt.amount += 1;
    assert!(
        !receipt.verify_against_onchain_bundle(&bundle_leaf_be, None),
        "tampered receipt must fail"
    );
    println!("Mode 1 Tampered (+1)  : REJECTED");

    // -------------------------------------------------------------------------
    // Mode 3: 1-Call Live ZK Proof of Holdings (`audren-balance-proof/v2`, BLS12-381)
    // Prove >= 20 SOL across 2 shielded notes in CompactWalletStore (14 + 11 = 25 SOL hidden!)
    // -------------------------------------------------------------------------
    let prover = AudrenProver::from_canonical_pk();
    let mut store = CompactWalletStore::new(0, 0);
    let holdings_amounts = [14_000_000_000u64, 11_000_000_000u64];
    let mut leaves_be = Vec::new();
    for (i, &amt) in holdings_amounts.iter().enumerate() {
        let tw_be = fr_from_u64(500 + i as u64);
        let bl_be = fr_from_u64(900 + i as u64);
        let tw = fr_from_be_bytes_strict(&tw_be).unwrap();
        let bl = fr_from_be_bytes_strict(&bl_be).unwrap();
        let st = derive_stealth_owner(treasury_spend_pk_fr, tw);
        let cm = compute_note_commitment(st, asset_id, amt, bl);
        let up = compute_deposit_user_pre(st, bl);
        let bl_leaf = compute_deposit_bundle(up, asset_id, amt, i as u64);
        let note_nf = compute_real_nullifier(treasury_nk_fr, bl_leaf, 0);
        let leaf_bytes = fr_to_be_bytes(&bl_leaf);
        leaves_be.push(leaf_bytes);
        store.frontier_bundles.push(leaf_bytes);
        store.notes.push(OwnedNote {
            pool_id: 0,
            bundle_index: i as u64,
            slot_in_bundle: 0,
            bundle_kind: BUNDLE_KIND_DEPOSIT,
            memo_index: i as u64,
            mint: WSOL_MINT,
            amount: amt,
            tweak: tw_be,
            blinding: bl_be,
            stealth_owner: fr_to_be_bytes(&st),
            commitment: fr_to_be_bytes(&cm),
            bundle_leaf: leaf_bytes,
            nullifier: fr_to_be_bytes(&note_nf),
            sib_a: [0u8; 32],
            sib_b: [0u8; 32],
            sib_c: [0u8; 32],
            producer_nf0: [0u8; 32],
            exec_other_out_amount: 0,
            exec_other_rfd_amount: 0,
            payment_id: [0u8; MEMO_PAYMENT_ID_LEN],
            is_dynamic: false,
            is_refund: false,
            spent: false,
            spent_nf_index: None,
            authenticated: true,
            frozen_intra_siblings: None,
        });
    }
    store.next_memo_index = holdings_amounts.len() as u64;

    let (tree_raw, rh_raw) = build_mock_tree_and_roots(&prover, &leaves_be, 500_000);
    let rh = GlobalRootHistory::decode_boxed(&rh_raw).expect("decode GlobalRootHistory");
    let min_threshold = 20_000_000_000u64; // >= 20 SOL (actual 25 SOL stays hidden)
    let challenge = derive_gateway_holdings_challenge("audit.example", &WSOL_MINT, 486_111)
        .expect("derive stateless challenge");

    // In production, call `prove_threshold_balance_from_store_os_rng` (uses OsRng automatically).
    let proof = prove_threshold_balance_from_store_with_rng(
        &prover,
        &treasury,
        &store,
        &tree_raw,
        &rh,
        &AUDREN_PROGRAM_ID,
        &WSOL_MINT,
        min_threshold,
        "audit.example",
        &challenge,
        2_000_000_000,
        8,
        &mut rng,
    )
    .expect("1-call Mode 3 BLS12-381 Groth16 proof");

    let header = encode_balance_proof_header(&proof).expect("compact header");
    let decoded = decode_balance_proof_header(&header).expect("decode header");
    let mut expected =
        BalanceProofVerifyExpectation::new(WSOL_MINT, min_threshold, "audit.example", challenge);
    expected.now_unix_override = Some(1_750_000_000);
    expected.require_expiry = true;

    let summary =
        verify_threshold_balance_proof_crypto(&decoded, &expected).expect("BLS12-381 crypto check");
    let rpc_accs = derive_balance_proof_rpc_accounts(&summary);

    // IMPORTANT FOR LIVE SOLANA RPC CALLERS:
    // Spent `NullifierPDA`s have `space = 0` (`data.is_empty()`) and `owner == AUDREN_PROGRAM_ID`,
    // whereas 1-lamport dust-griefed unspent PDAs have `owner == SystemProgram`. Populate
    // `nullifiers_owned_by_program[i]` using `acc.is_some_and(|a| a.owner == AUDREN_PROGRAM_ID)`.
    let unspent = vec![false; rpc_accs.nullifier_pdas.len()];
    let verified = verify_balance_proof_on_chain_state(&summary, &rh_raw, &[], &unspent, Some(500_000))
        .expect("live unspent Mode 3 proof must pass");
    println!(
        "Mode 3 Offline >= 20 SOL : VALID (proven >= {} lamports, {} sub-proofs, {} unspent nullifiers; 25 SOL exact balance hidden, header={} B)",
        verified.summary.proven_threshold,
        verified.summary.sub_proof_count,
        verified.summary.unique_nullifiers.len(),
        header.len()
    );

    let spent = vec![true, false];
    assert!(
        verify_balance_proof_on_chain_state(&summary, &rh_raw, &[], &spent, Some(500_000)).is_err(),
        "spent note must fail live Mode 3 verification"
    );
    println!(
        "Mode 3 Spent Note        : REJECTED (offline fixture 0-byte NullifierPDA non-existence enforced)"
    );
}
