//! A first payment to somebody, then a cheaper repeat payment.

use audren_client::directory::{directory_text, key_id, Recipient};
use audren_client::ix::ix_register_stealth_dir;
use audren_client::{inv_ref_text, AssetRef, AudrenWallet, KeyScope};
use audren_core::{CLUSTER_ID_MAINNET, DEFAULT_PROGRAM_ID, WSOL_MINT};
use audren_prover::{receive_stealth_xwing_identity, CH_DIR_INIT_TO_RESP};
use ed25519_dalek::{Signer, SigningKey};
use solana_address::Address;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let alice = AudrenWallet::from_seed([0x81; 32]);
    let bob = AudrenWallet::from_seed([0x82; 32]);
    let program_id = Address::new_from_array(DEFAULT_PROGRAM_ID);
    let wsol = AssetRef::new(WSOL_MINT, 9).id();

    // 1. Bob switches private payments on for his Solana address. His Solana wallet signs his
    // receiving keys, once: they can never be changed afterwards. The builder refuses a wrong
    // signature.
    let bob_solana = SigningKey::from_bytes(&[0x83; 32]);
    let bob_address = Address::new_from_array(bob_solana.verifying_key().to_bytes());
    let bob_keys = bob.public_address();
    let text = directory_text(
        &bob_address,
        &program_id,
        &CLUSTER_ID_MAINNET,
        &key_id(&bob_keys),
    );
    let signature = bob_solana.sign(text.as_bytes()).to_bytes();
    let register = ix_register_stealth_dir(
        &program_id,
        &CLUSTER_ID_MAINNET,
        &bob_address,
        &bob_keys,
        &signature,
    )?;

    // 2. Alice pays what Bob gave her. For a Solana address or `aud1…`, read the account at
    // `directory_entry` and pass its owner and data to `keys`: it returns keys only when they are
    // really Bob's. The long address holds the keys itself.
    let to = Recipient::parse(&bob_address.to_string())?;
    assert_eq!(
        to.directory_entry(&program_id),
        Some(register.accounts[1].pubkey)
    );
    let to = Recipient::parse(&bob.full_address())?;
    let keys = to.keys(None, &program_id, &CLUSTER_ID_MAINNET)?;
    let scope = KeyScope {
        program_id: &DEFAULT_PROGRAM_ID,
        cluster: "mainnet-beta",
        epoch: 0,
    };
    let first = alice.send_first_contact(&scope, &keys, 1_250_000_000, wsol, *b"INV-2026-01")?;
    // The salt goes into Alice's change note. That is how her seed alone finds this payment and the
    // channel to Bob again.
    let (.., change_memo) =
        alice.seal_self_backup_random_with_ref(750_000_000, wsol, first.salt)?;

    // 3. Bob opens the mail. It opens only for the note that is really on the chain.
    let (note, bob_channel) =
        receive_stealth_xwing_identity(bob.identity(), &first.mail, Some(&first.cm))
            .ok_or("not for Bob")?;
    assert_eq!(
        (note.amount, inv_ref_text(&note.inv_ref).as_str()),
        (1_250_000_000, "INV-2026-01")
    );

    // 4. The next payment needs 55 bytes instead of 1,166. Rotate before each one. This protects
    // earlier payments only: who learns the channel key can read the later ones.
    let mut channel = first.channel;
    channel.rotate();
    let (_, commitment, view_tag, memo) =
        channel.seal_payment_random(CH_DIR_INIT_TO_RESP, 750_000_000, wsol, *b"INV-2026-02")?;
    let (rotations, note) = bob_channel
        .open_payment_any_epoch(CH_DIR_INIT_TO_RESP, &view_tag, &memo, 4, Some(&commitment))
        .ok_or("not on this channel")?;
    assert_eq!(
        (rotations, note.amount, inv_ref_text(&note.inv_ref).as_str()),
        (1, 750_000_000, "INV-2026-02")
    );

    println!(
        "[shielded_transfer] OK: registration {} B, first payment {} B, repeat payment {} B, change memo {} B",
        register.data.len(),
        first.mail.len(),
        memo.len(),
        change_memo.len()
    );
    Ok(())
}
