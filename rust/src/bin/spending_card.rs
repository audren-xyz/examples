use audren_client::pda::card_pda;
use audren_client::AudrenWallet;
use audren_core::{DEFAULT_PROGRAM_ID, DOM_CARD_PAY};
use audren_prover::lms::verify_lms_h10;
use audren_prover::sha256_slices;
use solana_address::Address;

fn main() {
    let alice = AudrenWallet::from_seed(sha256_slices(&[b"ex/card/alice"]));
    let (card_kp, rec_close, rec_sweep, rec_hash) = alice.derive_spending_card(0);
    let pid = Address::new_from_array(DEFAULT_PROGRAM_ID);
    let (card_addr, _) = card_pda(&pid, &card_kp.root(), &card_kp.lms_i, &rec_hash);
    let msg = [DOM_CARD_PAY, card_addr.as_ref(), &[0x11; 32], &[0x22; 32], &5_000_000u64.to_le_bytes()].concat();
    let sig = card_kp.sign(0, &msg, [0x42; 32]).unwrap();
    assert!(verify_lms_h10(&card_kp.root(), &card_kp.lms_i, 0, &msg, &sig));
    assert_ne!(rec_close, rec_sweep);
    assert_ne!(rec_hash, [0u8; 32]);
    println!("1-TX $5 Coffee RFC 8554 LMS_H10 verified ({} B sig, card PDA = {card_addr})!", sig.len());
}
