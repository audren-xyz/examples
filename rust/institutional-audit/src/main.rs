//! Audren v1 Example — Mode 1 Selective Disclosure, Mode 2 Read-Only FullViewingKey Audit,
//! and Mode 3 Live Zero-Knowledge Proof of Holdings & Threshold Proofs (`audren-balance-proof/v1`).
//!
//! Privacy boundary for Mode 3:
//! Live unspentness checks each backing note's 0-byte `NullifierPDA` (`owner == AUDREN_PROGRAM_ID`)
//! on Solana, disclosing those nullifier(s) to the verifier (who can observe when that specific
//! note is later spent on-chain, or correlate two colluding verifiers given proofs for the same
//! unspent note). Rotating the note via a private `Transact` self-transfer isolates future spends.

use audren_client::{
    audren_circuits::{
        merkle::{compute_subtree_256_root, compute_super_root_4ary, zero_hashes_4ary},
        note::{compute_note_commitment, compute_real_nullifier, derive_asset_id, derive_stealth_owner},
        poseidon::{fr_from_be_bytes_strict, fr_to_be_bytes, poseidon4},
    },
    audren_core::{
        layout::{
            GlobalRootHistory, MEMO_CT_LEN, MEMO_ENTRY_WIRE_LEN, MEMO_PAYMENT_ID_LEN, ROOTS_MAGIC,
            ROOT_HISTORY_LEN, RT_OFF_BUMP, RT_OFF_EPOCH_COUNT, RT_OFF_EPOCH_CURSOR,
            RT_OFF_EPOCH_INTERVAL, RT_OFF_EPOCH_RING, RT_OFF_LATEST_LANE_COUNTS,
            RT_OFF_LATEST_LANE_ROOTS, RT_OFF_LATEST_SLOT, RT_OFF_LATEST_SUPER_ROOT, RT_OFF_MAGIC,
            RT_OFF_POOL_ID, RT_OFF_SLOT_COUNT, RT_OFF_SLOT_CURSOR, RT_OFF_SLOT_RING,
            RT_OFF_STABLE_EPOCH_ID, RT_OFF_STABLE_LANE_COUNTS, RT_OFF_STABLE_LANE_ROOTS,
            RT_OFF_STABLE_SLOT, RT_OFF_STABLE_SUPER_ROOT, RT_OFF_VERSION,
        },
        DEFAULT_ROOT_EPOCH_INTERVAL, NUM_LANES, PROTOCOL_VERSION, WSOL_MINT,
    },
    balance_proof::{
        balance_proof_rpc_accounts, decode_balance_proof_header, derive_gateway_holdings_challenge,
        encode_balance_proof_header, prove_threshold_balance_from_store,
        verify_threshold_balance_proof_on_chain, BalanceProofVerifyExpectation,
        ProveHoldingsParams,
    },
    keys::{
        encrypt_self_note_memo_with_payment_id, try_decrypt_and_verify_memo_entry, AudrenKeys,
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

fn build_mock_root_history(lane0_leaves_be: &[[u8; 32]], latest_slot: u64) -> Vec<u8> {
    let lane0_leaves: Vec<_> = lane0_leaves_be
        .iter()
        .map(|b| fr_from_be_bytes_strict(b).unwrap())
        .collect();
    let zeros = zero_hashes_4ary();
    let mut lane0_root = compute_subtree_256_root(&lane0_leaves, lane0_leaves.len());
    for &zh in &zeros[4..18] {
        lane0_root = poseidon4(lane0_root, zh, zh, zh);
    }
    let mut lane_roots = [zeros[18]; NUM_LANES];
    lane_roots[0] = lane0_root;
    let super_root = fr_to_be_bytes(&compute_super_root_4ary(&lane_roots));

    let mut buf = vec![0u8; ROOT_HISTORY_LEN];
    buf[RT_OFF_MAGIC..RT_OFF_MAGIC + 8].copy_from_slice(&ROOTS_MAGIC);
    buf[RT_OFF_VERSION] = PROTOCOL_VERSION;
    buf[RT_OFF_BUMP] = 254;
    buf[RT_OFF_SLOT_CURSOR..RT_OFF_SLOT_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
    buf[RT_OFF_POOL_ID..RT_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
    buf[RT_OFF_EPOCH_CURSOR..RT_OFF_EPOCH_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
    buf[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
    buf[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
    buf[RT_OFF_LATEST_SLOT..RT_OFF_LATEST_SLOT + 8].copy_from_slice(&latest_slot.to_le_bytes());
    buf[RT_OFF_STABLE_SLOT..RT_OFF_STABLE_SLOT + 8].copy_from_slice(&latest_slot.to_le_bytes());
    buf[RT_OFF_STABLE_EPOCH_ID..RT_OFF_STABLE_EPOCH_ID + 8]
        .copy_from_slice(&(latest_slot / DEFAULT_ROOT_EPOCH_INTERVAL).to_le_bytes());
    buf[RT_OFF_EPOCH_INTERVAL..RT_OFF_EPOCH_INTERVAL + 8]
        .copy_from_slice(&DEFAULT_ROOT_EPOCH_INTERVAL.to_le_bytes());
    buf[RT_OFF_LATEST_SUPER_ROOT..RT_OFF_LATEST_SUPER_ROOT + 32].copy_from_slice(&super_root);
    buf[RT_OFF_STABLE_SUPER_ROOT..RT_OFF_STABLE_SUPER_ROOT + 32].copy_from_slice(&super_root);
    for l in 0..NUM_LANES {
        let lr = fr_to_be_bytes(&lane_roots[l]);
        let cnt = if l == 0 { lane0_leaves.len() as u64 } else { 0 };
        buf[RT_OFF_LATEST_LANE_ROOTS + l * 32..RT_OFF_LATEST_LANE_ROOTS + (l + 1) * 32]
            .copy_from_slice(&lr);
        buf[RT_OFF_STABLE_LANE_ROOTS + l * 32..RT_OFF_STABLE_LANE_ROOTS + (l + 1) * 32]
            .copy_from_slice(&lr);
        buf[RT_OFF_LATEST_LANE_COUNTS + l * 8..RT_OFF_LATEST_LANE_COUNTS + (l + 1) * 8]
            .copy_from_slice(&cnt.to_le_bytes());
        buf[RT_OFF_STABLE_LANE_COUNTS + l * 8..RT_OFF_STABLE_LANE_COUNTS + (l + 1) * 8]
            .copy_from_slice(&cnt.to_le_bytes());
    }
    buf[RT_OFF_SLOT_RING..RT_OFF_SLOT_RING + 32].copy_from_slice(&super_root);
    buf[RT_OFF_SLOT_RING + 32..RT_OFF_SLOT_RING + 40]
        .copy_from_slice(&latest_slot.to_le_bytes());
    buf[RT_OFF_EPOCH_RING..RT_OFF_EPOCH_RING + 32].copy_from_slice(&super_root);
    buf[RT_OFF_EPOCH_RING + 32..RT_OFF_EPOCH_RING + 40]
        .copy_from_slice(&latest_slot.to_le_bytes());
    buf
}

fn main() {
    // OFFLINE DEMO ONLY: deterministic seed reproduces this demo cleanly.
    // Production wallets MUST generate seeds, ephemeral secrets, and Groth16 randomness via
    // `rand::rngs::OsRng` (e.g. `prove_threshold_balance_from_store_os_rng`).
    let mut rng = StdRng::seed_from_u64(0x4155_4452_454E_0001);
    let mut treasury_seed = [0u8; 32];
    let mut eph_secret = [0u8; 32];
    rng.fill_bytes(&mut treasury_seed);
    rng.fill_bytes(&mut eph_secret);

    let treasury = AudrenKeys::from_seed(&treasury_seed);
    let fvk = treasury.full_viewing_key();
    let amount = 250_000_000u64;
    let invoice_id: [u8; MEMO_PAYMENT_ID_LEN] = *b"INV-2026-00042";
    let (tweak, blinding, memo_106) = encrypt_self_note_memo_with_payment_id(
        &fvk.nk,
        eph_secret,
        amount,
        &WSOL_MINT,
        invoice_id,
    )
    .expect("valid self-memo nk key");
    let stealth = derive_stealth_owner(treasury.spend_pk, tweak);
    let asset_id = derive_asset_id(&WSOL_MINT);
    let cm_fr = compute_note_commitment(stealth, asset_id, amount, blinding);
    let cm_be = fr_to_be_bytes(&cm_fr);

    let vt = [memo_106[0], memo_106[1]];
    let epk: [u8; 32] = memo_106[2..34].try_into().unwrap();
    let ct: [u8; MEMO_CT_LEN] = memo_106[34..MEMO_ENTRY_WIRE_LEN].try_into().unwrap();
    let dec = try_decrypt_and_verify_memo_entry(&fvk, vt, &epk, &ct, &cm_be)
        .expect("FVK decrypts & Poseidon-verifies inbound note");
    assert_eq!(dec.amount, amount);
    assert_eq!(dec.payment_id, invoice_id);
    let global_leaf_idx = (1u64 << 36) | 42u64;
    let nf = fvk.real_nullifier(cm_fr, global_leaf_idx).unwrap();

    println!("=== Audren v1 Institutional Audit, Selective Disclosure & Mode 3 Holdings Proof ===");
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
        &to_hex(&nf)[..16]
    );

    let mut receipt = SelectiveDisclosureProof {
        pool_id: 0,
        lane_id: 1,
        leaf_index: 42,
        stealth_owner: fr_to_be_bytes(&stealth),
        mint: WSOL_MINT,
        amount,
        blinding: fr_to_be_bytes(&blinding),
        commitment: cm_be,
    };
    assert!(receipt.verify_against_leaf(&cm_be), "genuine receipt must pass");
    println!("Mode 1 Genuine Receipt: VALID (reveals only leaf #42, 0 unrelated history)");

    receipt.amount += 1;
    assert!(!receipt.verify_against_leaf(&cm_be), "tampered receipt must fail");
    println!("Mode 1 Tampered (+1)  : REJECTED");

    // -------------------------------------------------------------------------
    // Mode 3: 1-Call Live ZK Proof of Holdings (`audren-balance-proof/v1`)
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
        let st = derive_stealth_owner(treasury.spend_pk, tw);
        let cm = compute_note_commitment(st, asset_id, amt, bl);
        let note_nf = compute_real_nullifier(treasury.nk, cm, i as u64);
        let cm_bytes = fr_to_be_bytes(&cm);
        leaves_be.push(cm_bytes);
        store.lanes[0].frontier_leaves.push(cm_bytes);
        store.notes.push(OwnedNote {
            pool_id: 0,
            lane_id: 0,
            leaf_index: i as u64,
            global_leaf_index: i as u64,
            mint: WSOL_MINT,
            amount: amt,
            tweak: tw_be,
            blinding: bl_be,
            stealth_owner: fr_to_be_bytes(&st),
            commitment: cm_bytes,
            nullifier: fr_to_be_bytes(&note_nf),
            payment_id: [0u8; MEMO_PAYMENT_ID_LEN],
            is_dynamic: false,
            spent: false,
            frozen_intra_siblings: None,
            frozen_intra_positions: None,
        });
    }
    store.lanes[0].next_memo_leaf = holdings_amounts.len() as u64;

    let rh_bytes = build_mock_root_history(&leaves_be, 500_000);
    let rh = GlobalRootHistory::decode_boxed(&rh_bytes).expect("decode GlobalRootHistory");
    let min_threshold = 20_000_000_000u64; // >= 20 SOL (actual 25 SOL stays hidden)
    let challenge = derive_gateway_holdings_challenge("audit.example", &WSOL_MINT, 486_111)
        .expect("derive stateless challenge");

    // In production, call `prove_threshold_balance_from_store_os_rng` (uses OsRng automatically).
    let params = ProveHoldingsParams::new(
        WSOL_MINT,
        min_threshold,
        "audit.example",
        challenge,
        2_000_000_000,
    );
    let proof =
        prove_threshold_balance_from_store(&prover, &treasury, &store, &rh, &params, &mut rng)
            .expect("1-call Mode 3 Groth16 proof");

    let header = encode_balance_proof_header(&proof).expect("compact header");
    let decoded = decode_balance_proof_header(&header).expect("decode header");
    let rpc_accs = balance_proof_rpc_accounts(&decoded).expect("derive RPC accounts");
    let mut expected =
        BalanceProofVerifyExpectation::new(WSOL_MINT, min_threshold, "audit.example", challenge);
    expected.now_unix = Some(1_750_000_000);
    expected.require_expiry = true;

    // IMPORTANT FOR LIVE SOLANA RPC CALLERS:
    // Spent `NullifierPDA`s have `space = 0` (`data.is_empty()`) and `owner == AUDREN_PROGRAM_ID`,
    // whereas 1-lamport dust-griefed unspent PDAs have `owner == SystemProgram`. Populate
    // `nullifier_account_exists[i]` using `acc.is_some_and(|a| a.owner == AUDREN_PROGRAM_ID)`
    // (NEVER require `!a.data.is_empty()`).
    let unspent = vec![false; rpc_accs.nullifier_pdas.len()];
    let verified =
        verify_threshold_balance_proof_on_chain(&decoded, &expected, &rh_bytes, &unspent, None)
            .expect("live unspent Mode 3 proof must pass");
    println!(
        "Mode 3 Offline >= 20 SOL : VALID (proven >= {} lamports, {} sub-proofs, {} unspent nullifiers; 25 SOL exact balance hidden, header={} B)",
        verified.proven_threshold,
        verified.sub_proof_count,
        verified.unique_nullifiers.len(),
        header.len()
    );

    let spent = vec![true, false];
    assert!(
        verify_threshold_balance_proof_on_chain(&decoded, &expected, &rh_bytes, &spent, None)
            .is_err(),
        "spent note must fail live Mode 3 verification"
    );
    println!("Mode 3 Spent Note        : REJECTED (offline fixture 0-byte NullifierPDA non-existence enforced)");
}
