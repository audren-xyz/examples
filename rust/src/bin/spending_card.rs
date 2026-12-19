use audren_client::pda::{card_ata_pda, card_pda};
use audren_client::AudrenWallet;
use audren_core::{ASSET_NATIVE_SOL, DEFAULT_PROGRAM_ID, WSOL_MINT};
use audren_prover::{
    compute_card_config_hash, sha256_slices, verify_card_reclaim_sig, verify_card_sig,
    CARD_PROOF_LEN, CARD_RECLAIM_SIG_LEN, HostSha256,
};
use solana_address::Address;

fn main() {
    let alice = AudrenWallet::from_seed(sha256_slices(&[b"ex/card/alice"]));
    let pid = Address::new_from_array(DEFAULT_PROGRAM_ID);
    let reclaim_dest = [0x99u8; 32];
    let inactivity_slots = 216_000u64;

    // 1. Derive 1,024-tap tweaked-SHA-256 WOTS+ Spending Card + canonical PDAs
    let mut card = alice.derive_spending_card(
        0,
        ASSET_NATIVE_SOL,
        &[0u8; 32],
        &reclaim_dest,
        inactivity_slots,
        0,
    );
    let cfg_hash = compute_card_config_hash(
        HostSha256,
        ASSET_NATIVE_SOL,
        &[0u8; 32],
        &card.root,
        &card.recovery_root,
        &reclaim_dest,
        inactivity_slots,
    );
    let (card_addr, _) = card_pda(&pid, &card.card_id, &cfg_hash);
    let (card_ata, _) = card_ata_pda(&pid, &card_addr);

    // 2. 1-TX Everyday Payment ($5 coffee tap) using persist-before-release signing
    let merchant = [0x22u8; 32];
    let mut persisted_counter = 0u16;
    let pay_sig = card
        .sign_tap_persisted(
            HostSha256,
            card_addr.as_array(),
            0,
            &merchant,
            &[0u8; 32],
            5_000_000,
            0,
            0,
            500,
            [0x42; 16],
            |next| -> Result<(), &'static str> {
                persisted_counter = next;
                Ok(())
            },
        )
        .expect("sign WOTS+ card pay");
    assert_eq!(persisted_counter, 1);
    assert_eq!(pay_sig.len(), CARD_PROOF_LEN);
    verify_card_sig(
        HostSha256,
        &card.card_id,
        card_addr.as_array(),
        &card.root,
        0,
        500,
        &merchant,
        &[0u8; 32],
        5_000_000,
        0,
        0,
        &pay_sig,
    )
    .expect("verify WOTS+ card pay");

    // 3. Stateless Deterministic 576 B Cold-Seed Reclaim (works even if phone is lost!)
    let reclaim_sig = card.sign_reclaim(HostSha256, card_addr.as_array(), &reclaim_dest);
    assert_eq!(reclaim_sig.len(), CARD_RECLAIM_SIG_LEN);
    verify_card_reclaim_sig(
        HostSha256,
        &card.card_id,
        card_addr.as_array(),
        &card.recovery_root,
        &reclaim_dest,
        &reclaim_sig,
    )
    .expect("verify WOTS+ cold reclaim");

    // 4. Zero-KEM Portable Bearer Claim Link (`audb1...`)
    let (claim_link, _owner_pk, _rho) = AudrenWallet::create_bearer_link([0x55; 32], &WSOL_MINT);
    assert!(claim_link.starts_with("audb1"));

    println!(
        "[rust spending_card] OK — card={card_addr} ata={card_ata} tapSig={} B reclaimSig={} B bearer={}...",
        pay_sig.len(),
        reclaim_sig.len(),
        &claim_link[..24]
    );
}
