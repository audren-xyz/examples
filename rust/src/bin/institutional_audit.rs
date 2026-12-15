use audren_client::disclosure::{generate_mode3_threshold_proof_with_imt, verify_mode3_threshold_proof};
use audren_client::trees::{CommitmentTree, IndexedNullifierTree};
use audren_client::AudrenWallet;
use audren_core::WSOL_MINT;
use audren_prover::memos::{decode_deposit_memo, encode_deposit_memo};
use audren_prover::{derive_asset_id_kb, sha256_slices};
use audren_stark_core::field::Kb;
use audren_stark_core::poseidon2::{compute_note_cm_kb, digest_to_bytes, zero_digest_at};
use audren_stark_core::witness::InputNoteWitness;

fn main() {
    let treasury = AudrenWallet::from_seed(sha256_slices(&[b"ex/treasury"]));
    let wsol = derive_asset_id_kb(&WSOL_MINT);
    let (st, bl4, memo) = encode_deposit_memo(&treasury.view.self_ss, 9u64.to_le_bytes(), &treasury.view.spend_pk, &wsol, 10_000_000_000, None);
    let cm = compute_note_cm_kb(&st, &wsol, 10_000_000_000, &bl4);
    let dec = decode_deposit_memo(&treasury.view.self_ss, &treasury.view.spend_pk, &digest_to_bytes(&cm), &memo, &[wsol], true).unwrap();
    let mut tree = CommitmentTree::new();
    tree.append_bundle(cm, zero_digest_at(0), zero_digest_at(0));
    // Populate IMT with 64 historical nullifiers to prove Mode 3 works against realistic non-empty trees!
    let mut imt = IndexedNullifierTree::new();
    for i in 0u32..64 {
        imt.insert(sha256_slices(&[b"ex/spent/", &i.to_le_bytes()])).unwrap();
    }

    // Prove holdings >= 5.0 SOL without revealing the true 10.0 SOL balance!
    let tbp = generate_mode3_threshold_proof_with_imt(
        treasury.spend_sk,
        wsol,
        [
            InputNoteWitness { eph: dec.eph, amount: dec.amount, blind: dec.blind4, leaf_idx: 0, merkle_siblings: tree.path(0), is_dummy: false },
            InputNoteWitness { eph: zero_digest_at(0), amount: 0, blind: [Kb(1); 4], leaf_idx: 0, merkle_siblings: [[Kb::ZERO; 8]; 32], is_dummy: true },
        ],
        tree.root(),
        &imt,
        5_000_000_000,
        [0xAB; 32],
        [0xCD; 32],
    )
    .unwrap();
    assert!(verify_mode3_threshold_proof(&tbp, &tree.root_bytes(), &imt.root()));
    println!("Mode 3 PQ ZK Threshold Proof verified against 64-entry IMT (>= 5 SOL proven while hiding exact 10 SOL balance)!");
}
