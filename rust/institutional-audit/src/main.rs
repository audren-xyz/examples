//! Audren v1 Example — Mode 1 Selective Disclosure, Mode 2 Read-Only FullViewingKey Audit,
//! and Mode 3 Live Zero-Knowledge Proof of Holdings & Threshold Proofs (`audren-balance-proof/v1`).

use audren_client::{
    audren_circuits::{
        merkle::{build_historical_witness_4ary, compute_super_root_4ary, zero_hashes_4ary},
        note::{compute_note_commitment, derive_asset_id, derive_stealth_owner},
        poseidon::{fr_from_be_bytes_strict, fr_to_be_bytes, poseidon4},
    },
    audren_core::{
        layout::{
            MEMO_CT_LEN, MEMO_ENTRY_WIRE_LEN, MEMO_PAYMENT_ID_LEN, ROOT_HISTORY_LEN, RT_OFF_BUMP,
            RT_OFF_EPOCH_COUNT, RT_OFF_EPOCH_CURSOR, RT_OFF_EPOCH_INTERVAL, RT_OFF_LATEST_SLOT,
            RT_OFF_POOL_ID, RT_OFF_SLOT_COUNT, RT_OFF_SLOT_CURSOR, RT_OFF_SLOT_RING,
            RT_OFF_VERSION,
        },
        AUDREN_PROGRAM_ID, ROOT_ENTRY_LEN, ROOT_RING_SLOT, WSOL_MINT,
    },
    balance_proof::{
        balance_proof_rpc_accounts, decode_balance_proof_header, encode_balance_proof_header,
        plan_threshold_balance_proof, prove_threshold_balance,
        verify_threshold_balance_proof_on_chain, BalanceProofVerifyExpectation,
        ThresholdSubProofWitnessInput, MAX_BALANCE_PROOF_SUB_PROOFS,
    },
    keys::{
        encrypt_note_memo_with_payment_id, try_decrypt_and_verify_memo_entry, AudrenKeys,
        SelectiveDisclosureProof,
    },
    prover::AudrenProver,
    store::OwnedNote,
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

fn build_mock_root_history(
    pool_id: u32,
    slot_idx: usize,
    super_root: &[u8; 32],
    latest_slot: u64,
) -> Vec<u8> {
    let mut buf = vec![0u8; ROOT_HISTORY_LEN];
    buf[0..8].copy_from_slice(b"AUD1RT01");
    buf[RT_OFF_VERSION] = 1;
    buf[RT_OFF_BUMP] = 254;
    buf[RT_OFF_SLOT_CURSOR..RT_OFF_SLOT_CURSOR + 2].copy_from_slice(&(slot_idx as u16).to_le_bytes());
    buf[RT_OFF_POOL_ID..RT_OFF_POOL_ID + 4].copy_from_slice(&pool_id.to_le_bytes());
    buf[RT_OFF_EPOCH_CURSOR..RT_OFF_EPOCH_CURSOR + 2].copy_from_slice(&0u16.to_le_bytes());
    buf[RT_OFF_SLOT_COUNT..RT_OFF_SLOT_COUNT + 2]
        .copy_from_slice(&((slot_idx + 1) as u16).to_le_bytes());
    buf[RT_OFF_EPOCH_COUNT..RT_OFF_EPOCH_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
    buf[RT_OFF_LATEST_SLOT..RT_OFF_LATEST_SLOT + 8].copy_from_slice(&latest_slot.to_le_bytes());
    buf[RT_OFF_EPOCH_INTERVAL..RT_OFF_EPOCH_INTERVAL + 8].copy_from_slice(&32u64.to_le_bytes());
    let off = RT_OFF_SLOT_RING + slot_idx * ROOT_ENTRY_LEN;
    buf[off..off + 32].copy_from_slice(super_root);
    buf[off + 32..off + 40].copy_from_slice(&latest_slot.to_le_bytes());
    buf
}

fn main() {
    // TEST VECTOR ONLY: deterministic seed for reproducible offline demo output.
    // Production wallets MUST generate seeds and ephemeral secrets from `rand::rngs::OsRng`.
    let mut rng = StdRng::seed_from_u64(0x4155_4452_454E_0001);
    let mut treasury_seed = [0u8; 32];
    let mut eph_secret = [0u8; 32];
    rng.fill_bytes(&mut treasury_seed);
    rng.fill_bytes(&mut eph_secret);

    let treasury = AudrenKeys::from_seed(&treasury_seed);
    let fvk = treasury.full_viewing_key();
    let amount = 250_000_000u64;
    let invoice_id: [u8; MEMO_PAYMENT_ID_LEN] = *b"INV-2026-00042";
    let (tweak, blinding, memo_106) = encrypt_note_memo_with_payment_id(
        &treasury.view_pk,
        eph_secret,
        amount,
        &WSOL_MINT,
        invoice_id,
    )
    .expect("valid recipient view_pk");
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
    // Mode 3: Live ZK Proof of Holdings & Threshold Proofs (`audren-balance-proof/v1`)
    // Prove >= 20 SOL across 2 shielded notes (14 SOL + 11 SOL = 25 SOL hidden!)
    // -------------------------------------------------------------------------
    let prover = AudrenProver::from_canonical_pk();
    let holdings_amounts = [14_000_000_000u64, 11_000_000_000u64];
    let mut notes = Vec::new();
    let mut leaves = Vec::new();
    for (i, &amt) in holdings_amounts.iter().enumerate() {
        let tw_be = fr_from_u64(500 + i as u64);
        let bl_be = fr_from_u64(900 + i as u64);
        let tw = fr_from_be_bytes_strict(&tw_be).unwrap();
        let bl = fr_from_be_bytes_strict(&bl_be).unwrap();
        let st = derive_stealth_owner(treasury.spend_pk, tw);
        let cm = compute_note_commitment(st, asset_id, amt, bl);
        leaves.push(cm);
        notes.push(OwnedNote {
            pool_id: 0,
            lane_id: 0,
            leaf_index: i as u64,
            global_leaf_index: i as u64,
            mint: WSOL_MINT,
            amount: amt,
            tweak: tw_be,
            blinding: bl_be,
            stealth_owner: fr_to_be_bytes(&st),
            commitment: fr_to_be_bytes(&cm),
            nullifier: [0u8; 32],
            payment_id: [0u8; MEMO_PAYMENT_ID_LEN],
            is_dynamic: false,
            spent: false,
            frozen_intra_siblings: None,
            frozen_intra_positions: None,
        });
    }

    let zeros = zero_hashes_4ary();
    let mut lane_roots = [zeros[18]; 16];
    let tmp_path = build_historical_witness_4ary(
        0,
        0,
        &lane_roots,
        leaves.len() as u64,
        &[],
        &leaves,
        Some(&leaves),
    );
    let mut lane0_root = leaves[0];
    for lvl in 0..18 {
        let mut ch = [zeros[0]; 4];
        let pos = tmp_path.positions[lvl] as usize;
        let mut s = 0;
        for (c, slot) in ch.iter_mut().enumerate() {
            if c == pos {
                *slot = lane0_root;
            } else {
                *slot = tmp_path.siblings[lvl][s];
                s += 1;
            }
        }
        lane0_root = poseidon4(ch[0], ch[1], ch[2], ch[3]);
    }
    lane_roots[0] = lane0_root;
    let super_root = compute_super_root_4ary(&lane_roots);
    let super_root_be = fr_to_be_bytes(&super_root);
    let paths: Vec<_> = (0..notes.len())
        .map(|i| {
            build_historical_witness_4ary(
                0,
                i as u64,
                &lane_roots,
                leaves.len() as u64,
                &[],
                &leaves,
                Some(&leaves),
            )
        })
        .collect();

    let min_threshold = 20_000_000_000u64; // >= 20 SOL (actual 25 SOL stays hidden)
    let plan = plan_threshold_balance_proof(&notes, min_threshold, MAX_BALANCE_PROOF_SUB_PROOFS, None)
        .expect("25 SOL covers >= 20 SOL");
    let challenge = [0x42u8; 32];
    let sub_inputs: Vec<ThresholdSubProofWitnessInput> = plan
        .chunks
        .iter()
        .map(|chunk| ThresholdSubProofWitnessInput {
            notes: chunk.notes.clone(),
            merkle_paths: chunk
                .notes
                .iter()
                .map(|n| paths[n.leaf_index as usize].clone())
                .collect(),
            sub_threshold: chunk.sub_threshold,
            super_root: super_root_be,
            root_ring_kind: ROOT_RING_SLOT,
            root_ring_idx: 0,
        })
        .collect();

    let proof = prove_threshold_balance(
        &prover,
        &treasury,
        &AUDREN_PROGRAM_ID,
        0,
        &WSOL_MINT,
        min_threshold,
        "audit.example",
        challenge,
        2_000_000_000,
        false,
        &sub_inputs,
        &mut rng,
    )
    .expect("Mode 3 Groth16 proof");

    let header = encode_balance_proof_header(&proof).expect("compact header");
    let decoded = decode_balance_proof_header(&header).expect("decode header");
    let rpc_accs = balance_proof_rpc_accounts(&decoded).expect("derive RPC accounts");
    let rh_bytes = build_mock_root_history(0, 0, &super_root_be, 500_000);
    let mut expected =
        BalanceProofVerifyExpectation::new(WSOL_MINT, min_threshold, "audit.example", challenge);
    expected.now_unix = Some(1_750_000_000);
    expected.require_expiry = true;

    let unspent = vec![false; rpc_accs.nullifier_pdas.len()];
    let verified =
        verify_threshold_balance_proof_on_chain(&decoded, &expected, &rh_bytes, &unspent, Some(0))
            .expect("live unspent Mode 3 proof must pass");
    println!(
        "Mode 3 Live >= 20 SOL : VALID (proven >= {} lamports, {} sub-proofs, {} unspent nullifiers; 25 SOL exact balance hidden, header={} B)",
        verified.proven_threshold,
        verified.sub_proof_count,
        verified.unique_nullifiers.len(),
        header.len()
    );

    let spent = vec![true, false];
    assert!(
        verify_threshold_balance_proof_on_chain(&decoded, &expected, &rh_bytes, &spent, Some(0))
            .is_err(),
        "spent note must fail live Mode 3 verification"
    );
    println!("Mode 3 Spent Note     : REJECTED (live 0-byte NullifierPDA non-existence enforced)");
}
