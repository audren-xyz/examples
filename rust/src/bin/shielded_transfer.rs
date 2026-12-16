use audren_client::AudrenWallet;
use audren_core::WSOL_MINT;
use audren_prover::memos::{
    decode_tx_memo_body, derive_channel_ss, encode_tx_memo, ContactChannelTable,
};
use audren_prover::xwing::{decapsulate, encapsulate};
use audren_prover::{derive_asset_id_kb, sha256_slices};
use audren_stark_core::poseidon2::{compute_note_cm_kb, digest_to_bytes};

fn main() {
    let alice = AudrenWallet::from_seed(sha256_slices(&[b"ex/alice"]));
    let bob = AudrenWallet::from_seed(sha256_slices(&[b"ex/bob"]));
    let wsol = derive_asset_id_kb(&WSOL_MINT);

    // Send #1: First-ever stranger X-Wing handshake -> establishes PQ Contact Channel
    let (ss, ct) = encapsulate(&bob.view.xwing_pk).unwrap();
    assert_eq!(decapsulate(&bob.view.xwing_seed, &ct), ss);
    let chan_ss = derive_channel_ss(&ss);

    // Send #2: Repeat contact uses 0 B KEM + 13 B 24-bit view-tag memo (no extra KEM rent!)
    let nf0 = alice.view.spend_pk;
    let enc = encode_tx_memo(&chan_ss, &nf0, 1, &bob.view.spend_pk, &wsol, 750_000_000, Some(0));
    let cm = compute_note_cm_kb(&enc.stealth, &wsol, 750_000_000, &enc.eff_blind4);
    let mut table = ContactChannelTable::new();
    table.register_channel(chan_ss);
    let rec = table.try_decrypt_tx(&bob.view.self_ss, &bob.view.spend_pk, &digest_to_bytes(&nf0), 1, &digest_to_bytes(&cm), &enc.memo, &[wsol]).unwrap();
    let rec2 = decode_tx_memo_body(&chan_ss, &digest_to_bytes(&nf0), 1, &bob.view.spend_pk, &digest_to_bytes(&cm), &enc.memo, &[wsol]).unwrap();
    assert_eq!(rec.amount, 750_000_000);
    assert_eq!(rec2.amount, 750_000_000);
    println!("PQ Contact Channel verified: Send #1 {} B KEM -> Send #2 0 B KEM ({} B memo)!", ct.len(), enc.memo.len());
}
