use audren_client::pda::card_pda;
use audren_client::{create_bearer_claim_link, AudrenWallet};
use audren_core::{DEFAULT_PROGRAM_ID, DOM_CARD_PAY, WSOL_MINT};
use audren_prover::lms::verify_lms_h10;
use audren_prover::sha256_slices;
use solana_address::Address;

fn main() {
    let alice = AudrenWallet::from_seed(sha256_slices(&[b"ex/card/alice"]));

    // 1. Standard 1,024-tap Spending Card
    let (card_kp, rec_close, rec_sweep, rec_hash) = alice.derive_spending_card(0);
    let pid = Address::new_from_array(DEFAULT_PROGRAM_ID);
    let (card_addr, _) = card_pda(&pid, &card_kp.root(), &card_kp.lms_i, &rec_hash);
    let msg = [DOM_CARD_PAY, card_addr.as_ref(), &[0x11; 32], &[0x22; 32], &5_000_000u64.to_le_bytes()].concat();
    let sig = card_kp.sign(0, &msg, [0x42; 32]).unwrap();
    assert!(verify_lms_h10(&card_kp.root(), &card_kp.lms_i, 0, &msg, &sig));
    assert_ne!(rec_close, rec_sweep);
    assert_ne!(rec_hash, [0u8; 32]);

    // 2. Cryptographically Enforced Single-Use Burner Card (`max_spends = 1`, `q = 1023`)
    //    One 0x13 CardPay advances on-chain next_q -> 1024; 0x16 EmergencySweepCard still reclaims leftovers + ATA rent!
    let single_use = alice.export_delegated_card_leaves(1, 1).unwrap();
    assert_eq!(single_use.start_q, 1023);
    assert!(single_use.sign(0, &msg, [0x43; 32]).is_none());
    let burner_sig = single_use.sign(1023, &msg, [0x43; 32]).unwrap();
    assert!(verify_lms_h10(&single_use.lms_root, &single_use.lms_i, 1023, &msg, &burner_sig));

    // 3. Zero-KEM Portable Bearer Claim Link (`audb1...`)
    let (claim_link, _bearer_wallet) = create_bearer_claim_link([0x55; 32], &WSOL_MINT);
    assert!(claim_link.starts_with("audb1"));

    println!(
        "1-TX $5 Coffee LMS_H10 ({} B sig, card={card_addr}) + Single-Use Burner (q=1023) + Zero-KEM Claim Link ({}...) verified!",
        sig.len(),
        &claim_link[..24]
    );
}
