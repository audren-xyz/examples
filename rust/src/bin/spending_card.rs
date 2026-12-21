use audren_client::pda::card_pda;
use audren_client::trees::ParsedCardAccount;
use audren_client::{sign_card_cold_reclaim_fast, sign_card_tap, AudrenWallet};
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

    // 2. 1-TX Everyday Payment ($5 coffee tap). `sign_card_tap` derives the signing randomness from
    //    the card seed and the message, and stores the next tap index BEFORE releasing any signature
    //    byte: a retry of the same payment is byte-identical, a different payment needs a new leaf.
    let merchant = [0x22u8; 32];
    let tap_index = 0u16;
    let mut persisted_counter = 0u16;
    let pay_sig = sign_card_tap(
        &mut card,
        card_addr.as_array(),
        tap_index,
        &merchant,
        &[0u8; 32],
        5_000_000,
        0,
        0,
        500,
        |next| -> Result<(), &'static str> {
            persisted_counter = next; // production: write to durable storage, then return
            Ok(())
        },
    )
    .expect("sign WOTS+ card pay");
    assert_eq!(persisted_counter, tap_index + 1);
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

    // 3. Stateless Deterministic 576 B Cold-Seed Reclaim + Fast 4-Hash Card Discovery (zero WOTS+ tree build!)
    let reclaim_sig = card.sign_reclaim(HostSha256, card_addr.as_array(), &reclaim_dest);
    assert_eq!(reclaim_sig.len(), CARD_RECLAIM_SIG_LEN);
    let parsed_card = ParsedCardAccount {
        card_id: card.card_id,
        wots_root: card.root,
        asset_kind: ASSET_NATIVE_SOL,
        decimals: 9,
        card_bump: 0,
        next_tap: 1,
        mint_key: [0u8; 32],
        tok_prog_key: [0u8; 32],
        recovery_root: card.recovery_root,
        reclaim_dest,
        inactivity_slots,
        reclaim_after_slot: 0,
        card_ata_key: [0u8; 32], // Native SOL cards hold lamports directly on CardAccount (no SPL ATA)
        config_hash: cfg_hash,
    };
    // The tap is confirmed only when the on-chain counter is exactly `tap_index + 1`: a higher value
    // means a different tap landed, and a closed card (tombstone) is no evidence of payment.
    assert_eq!(parsed_card.next_tap, tap_index + 1);
    let matched = alice
        .match_card_account(&parsed_card, "mainnet-beta", 16, None)
        .expect("fast 4-hash card ownership match");
    assert_eq!(matched.display_card_nonce, 0);
    let fast_sig = sign_card_cold_reclaim_fast(
        &matched.recovery_seed,
        &card.card_id,
        card_addr.as_array(),
        &reclaim_dest,
    );
    assert_eq!(fast_sig, reclaim_sig);
    verify_card_reclaim_sig(
        HostSha256,
        &card.card_id,
        card_addr.as_array(),
        &card.recovery_root,
        &reclaim_dest,
        &fast_sig,
    )
    .expect("verify WOTS+ cold reclaim");

    // 4. Zero-KEM Portable Bearer Claim Link (`audb1...`)
    let (claim_link, _owner_pk, _rho) = AudrenWallet::create_bearer_link([0x55; 32], &WSOL_MINT);
    assert!(claim_link.starts_with("audb1"));

    println!(
        "[rust spending_card] OK — card={card_addr} tapSig={} B reclaimSig={} B bearerLen={}",
        pay_sig.len(),
        reclaim_sig.len(),
        claim_link.len()
    );
}
