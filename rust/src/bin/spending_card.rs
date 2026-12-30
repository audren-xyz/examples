//! Open a Card, pay with it, take the rest back with the seed alone.

use audren_client::ix::{ix_card_pay, ix_card_reclaim, ix_init_spending_card};
use audren_client::{AudrenWallet, CardSignError, CardTap, CardTerms};
use audren_core::{ASSET_NATIVE_SOL, CLUSTER_ID_DEVNET, CLUSTER_ID_MAINNET, DEFAULT_PROGRAM_ID};
use audren_prover::{verify_card_reclaim_sig, verify_card_sig, HostSha256};
use solana_address::Address;

fn main() -> Result<(), &'static str> {
    let alice = AudrenWallet::from_seed([0x33; 32]);
    let program_id = Address::new_from_array(DEFAULT_PROGRAM_ID);
    let payer = Address::new_from_array([0x11; 32]);
    let merchant = Address::new_from_array([0x22; 32]);
    let terms = CardTerms {
        program_id: &DEFAULT_PROGRAM_ID,
        cluster_id: &CLUSTER_ID_MAINNET,
        asset_kind: ASSET_NATIVE_SOL,
        mint: &[0; 32],
        reclaim_dest: &[0x99; 32], // The only address the rest of the money can go to.
        // After about a day without a payment, anybody can send it there. 0 = never.
        inactivity_slots: 216_000,
    };

    // 1. A new Card. It gets a random number, and its account keeps that number encrypted: the seed
    // alone finds the Card again.
    let mut card = alice.new_spending_card(&terms)?;
    let (init, card_address, fund_here) =
        ix_init_spending_card(&payer, 0, &card.public(), false, None)?;
    assert_eq!((card_address, fund_here), (card.address(), card.address()));

    // 2. A payment of 0.005 SOL. Store the number durably before you return: a one-time key must
    // never sign two payments.
    let mut stored_next_tap = 0;
    let tap = CardTap {
        leaf_idx: stored_next_tap,
        expiry_slot: 500,
        recipient: merchant.as_array(),
        relayer: &[0; 32], // Anybody may submit it.
        amount: 5_000_000,
        fee: 0,
        flags: 0,
    };
    let mut store = |next: u16| -> Result<(), &'static str> {
        stored_next_tap = next;
        Ok(())
    };
    let proof = card
        .sign_tap(&tap, &mut store)
        .map_err(|_| "nothing was signed")?;
    let pay = ix_card_pay(
        &program_id,
        &payer,
        &card_address,
        ASSET_NATIVE_SOL,
        None,
        None,
        false,
        None,
        &merchant,
        None,
        0,
        tap.leaf_idx,
        tap.amount,
        tap.fee,
        tap.expiry_slot,
        &proof,
    )?;
    // The same key refuses a second payment. To send this one again, send the same bytes again.
    let second = CardTap {
        amount: 6_000_000,
        ..tap
    };
    assert!(matches!(
        card.sign_tap(&second, &mut store),
        Err(CardSignError::LeafUsed)
    ));
    assert_eq!(stored_next_tap, 1);

    let verify = |tap: &CardTap| {
        verify_card_sig(
            HostSha256,
            card.card_id(),
            card.config_hash(),
            card.wots_root(),
            tap,
            &proof,
        )
    };
    assert!(verify(&tap).is_ok() && verify(&second).is_err());

    // The same number on another cluster is another Card, so a signature made here is worth nothing
    // there.
    let on_devnet = alice.spending_card(
        card.card_number(),
        &CardTerms {
            cluster_id: &CLUSTER_ID_DEVNET,
            ..terms
        },
        0,
    )?;
    assert_ne!(on_devnet.address(), card_address);

    // 3. The phone is lost. On a new one, `find_spending_cards` returns this Card from the seed and
    // all Card accounts of the program. Its reclaim signature can pay only `reclaim_dest`.
    let found = alice.spending_card(card.card_number(), &terms, stored_next_tap)?;
    let signature = found.sign_reclaim();
    assert!(verify_card_reclaim_sig(
        HostSha256,
        card.card_id(),
        card.config_hash(),
        card.recovery_root(),
        terms.reclaim_dest,
        &signature
    )
    .is_ok());
    let reclaim_dest = Address::new_from_array(*terms.reclaim_dest);
    let reclaim = ix_card_reclaim(
        &program_id,
        &payer,
        &card_address,
        ASSET_NATIVE_SOL,
        None,
        None,
        false,
        None,
        &reclaim_dest,
        Some(&signature),
    )?;

    println!(
        "[spending_card] OK: Card {card_address}, init {} B, payment {} B, reclaim {} B",
        init.data.len(),
        pay.data.len(),
        reclaim.data.len()
    );
    Ok(())
}
