use audren_client::AudrenWallet;
use audren_core::WSOL_MINT;
use audren_prover::{
    derive_asset_id, receive_stealth_xwing_identity, send_stealth_xwing_deterministic,
    sha256_slices, CH_DIR_INIT_TO_RESP,
};

fn main() {
    let _alice = AudrenWallet::from_seed(sha256_slices(&[b"ex/transfer/alice"]));
    let bob = AudrenWallet::from_seed(sha256_slices(&[b"ex/transfer/bob"]));
    let wsol = derive_asset_id(&WSOL_MINT);

    // 1. First contact: 1,166 B Hybrid PQ X-Wing mail with 88-bit inv_ref establishes a forward-secure Contact Channel
    let inv1 = *b"INV-2026-01";
    let (_rho1, cm1, mail1166, mut alice_chan) = send_stealth_xwing_deterministic(
        &bob.owner_pk(),
        &bob.public_address().xwing_pk,
        1_250_000_000,
        wsol,
        inv1,
        [0x31; 64],
    )
    .expect("seal X-Wing mail");
    let (dec1, bob_chan) =
        receive_stealth_xwing_identity(bob.identity(), &mail1166, Some(&cm1)).expect("open X-Wing mail");
    assert_eq!(dec1.amount, 1_250_000_000);
    assert_eq!(dec1.inv_ref, inv1);
    assert_eq!(dec1.cm, cm1);

    // 2. Repeat payment: 55 B Contact Channel memo + 24-bit view tag + encrypted inv_ref (0 B X-Wing overhead!)
    alice_chan.rotate();
    let inv2 = *b"INV-2026-02";
    let (_rho2, cm2, vt2, memo2) = alice_chan
        .seal_payment_deterministic(CH_DIR_INIT_TO_RESP, [0x44; 12], 750_000_000, wsol, inv2)
        .expect("seal channel payment");
    let (matched_step, dec2) = bob_chan
        .open_payment_any_epoch(CH_DIR_INIT_TO_RESP, &vt2, &memo2, 4, Some(&cm2))
        .expect("decrypt rotated 55 B channel payment");
    assert_eq!(dec2.amount, 750_000_000);
    assert_eq!(dec2.inv_ref, inv2);
    assert_eq!(matched_step, 1);

    println!(
        "[rust shielded_transfer] OK — first contact {} B X-Wing mail -> repeat {} B rotated Contact Channel (rotStep={matched_step})",
        mail1166.len(),
        memo2.len()
    );
}
