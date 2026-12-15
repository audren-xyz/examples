use audren_client::trees::CommitmentTree;
use audren_client::AudrenWallet;
use audren_core::WSOL_MINT;
use audren_prover::memos::{decode_deposit_memo, encode_deposit_memo};
use audren_prover::{derive_asset_id_kb, prove_joinsplit, sha256_slices, verify_joinsplit};
use audren_stark_core::field::Kb;
use audren_stark_core::poseidon2::{compute_note_cm_kb, digest_to_bytes, zero_digest_at};
use audren_stark_core::witness::{InputNoteWitness, OptionAWitness, OutputNoteWitness};

fn main() {
    let seed = sha256_slices(&[b"audren/pq/example/quickstart"]);
    let alice = AudrenWallet::from_seed(seed);
    let bob = AudrenWallet::from_seed(sha256_slices(&[b"audren/pq/example/bob"]));
    let wsol = derive_asset_id_kb(&WSOL_MINT);

    println!("Compact PQ Address (aud1...): {}", alice.view.compact_address());
    let (st, bl4, memo21) = encode_deposit_memo(&alice.view.self_ss, 1u64.to_le_bytes(), &alice.view.spend_pk, &wsol, 2_000_000_000, None);
    let cm = compute_note_cm_kb(&st, &wsol, 2_000_000_000, &bl4);
    let dec = decode_deposit_memo(&alice.view.self_ss, &alice.view.spend_pk, &digest_to_bytes(&cm), &memo21, &[wsol], true).unwrap();

    let mut tree = CommitmentTree::new();
    tree.append_bundle(cm, zero_digest_at(0), zero_digest_at(0));
    let w = OptionAWitness {
        spend_sk: alice.spend_sk,
        tx_asset_id: wsol,
        inputs: [
            InputNoteWitness { eph: dec.eph, amount: dec.amount, blind: dec.blind4, leaf_idx: 0, merkle_siblings: tree.path(0), is_dummy: false },
            InputNoteWitness { eph: zero_digest_at(0), amount: 0, blind: [Kb(1); 4], leaf_idx: 0, merkle_siblings: [[Kb::ZERO; 8]; 32], is_dummy: true },
        ],
        outputs: [
            OutputNoteWitness { recipient_pk: bob.view.spend_pk, amount: 1_500_000_000, blind: alice.view.spend_pk },
            OutputNoteWitness { recipient_pk: alice.view.spend_pk, amount: 500_000_000, blind: bob.view.spend_pk },
            OutputNoteWitness { recipient_pk: zero_digest_at(0), amount: 0, blind: zero_digest_at(0) },
        ],
        pub_out: 0,
        fee: 0,
        ctx_hash: sha256_slices(&[b"audren/pq/example/ctx"]),
    };
    let (proof, pi) = prove_joinsplit(2, &w, tree.root(), [7u8; 32]).unwrap();
    verify_joinsplit(2, &proof, &pi.to_bytes()).unwrap();
    println!("SmallWood+GKR Depth-31 proof verified ({} B, 0 B setup)!", proof.len());
}
