//! The secrets, addresses and route hashes of a private swap.
//!
//! The pool pays the input to an escrow address, the escrow calls the other program, and the output
//! goes back into the pool. It works with every Solana program that only needs a read-only signer,
//! such as the DEX aggregators and Kamino KLend. A program that wants a writable signer (Jupiter
//! Lend, Kamino KVault) needs a one-time keypair instead: withdraw to it, use the program, deposit
//! what comes out.

use audren_client::ix::{
    compute_ticket_open_ctx, encode_defi_rec_bundle, hash_router_spec,
    normalize_router_accounts_for_hash, AccountMeta,
};
use audren_client::pda::{
    asset_vault_pda, associated_token_address, defi_ticket_pda, escrow_auth_pda,
};
use audren_client::{AssetRef, AudrenWallet};
use audren_core::{DEFAULT_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID, WSOL_MINT};
use audren_prover::{digest_to_bytes, hash_nullifier, SUITE_1IN_UNION};
use solana_address::Address;

const USDC_MINT: Address = Address::from_str_const("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");

fn main() -> Result<(), &'static str> {
    let alice = AudrenWallet::from_seed([0x33; 32]);
    let program_id = Address::new_from_array(DEFAULT_PROGRAM_ID);
    let wsol_mint = Address::new_from_array(WSOL_MINT);
    // Native SOL has no mint a route could use: the pool swaps wrapped SOL.
    let wsol = AssetRef::new(WSOL_MINT, 9).id();
    let usdc = AssetRef::new(*USDC_MINT.as_array(), 6).id();

    // The note that pays for the swap.
    let (rho, ..) = alice.seal_self_backup_random(1_000_000_000, wsol)?;
    let nullifier = digest_to_bytes(&hash_nullifier(&alice.nk(), &rho, 0));

    // The one-time secrets of this swap: where the output goes, the salt of the escrow address, and
    // the key that cancels. The seed derives them again from the open ticket
    // (`defi_ephemeral_of_ticket`), so there is nothing to back up.
    let swap = alice.derive_defi_ephemeral_random()?;
    let (escrow, _) = escrow_auth_pda(&program_id, 0, &nullifier, &swap.escrow_salt);
    let (ticket, _) = defi_ticket_pda(&program_id, 0, &nullifier);
    let token_program = Address::new_from_array(SPL_TOKEN_PROGRAM_ID);
    let escrow_wsol = associated_token_address(&escrow, &wsol_mint, &token_program);
    let escrow_usdc = associated_token_address(&escrow, &USDC_MINT, &token_program);

    // The route as an aggregator returns it. Solana gives an account one writability for the whole
    // transaction, so hash the accounts with the flags the program will see: an account that is
    // writable anywhere is writable everywhere, and the escrow never is. A hash over the flags as
    // they were listed is refused (7125).
    let router = Address::new_from_array([0x43; 32]);
    let pool = Address::new_from_array([0x44; 32]);
    let listed = [
        AccountMeta::new(escrow, true),
        AccountMeta::new_readonly(escrow_wsol, false),
        AccountMeta::new(pool, false),
        AccountMeta::new_readonly(pool, false),
    ];
    let writable_outside_the_route = [escrow_wsol, escrow_usdc];
    let route =
        normalize_router_accounts_for_hash(&listed, &writable_outside_the_route, Some(&escrow));
    assert_eq!(
        route.iter().map(|a| a.is_writable).collect::<Vec<_>>(),
        [false, true, true, true]
    );
    let (route_data_hash, route_accounts_hash) =
        hash_router_spec(b"route instruction data", &route);

    // What the spend proof binds: nobody can send the money along another route, for a worse price,
    // or to another escrow.
    let ctx = |min_out: u64, escrow_salt: &[u8; 32]| {
        compute_ticket_open_ctx(
            &program_id,
            0,
            SUITE_1IN_UNION,
            0,
            route.len() as u8,
            1,
            1_000_000_000,
            0,
            min_out,
            500,
            &asset_vault_pda(&program_id, 0, wsol).0,
            &asset_vault_pda(&program_id, 0, usdc).0,
            &escrow_wsol,
            &escrow_usdc,
            &encode_defi_rec_bundle(&swap),
            None,
            &router,
            &route_data_hash,
            &route_accounts_hash,
            None,
            None,
            escrow_salt,
            &swap.cancel_hash(),
        )
    };
    assert_ne!(
        ctx(180_000_000, &swap.escrow_salt)?,
        ctx(170_000_000, &swap.escrow_salt)?
    );
    assert_ne!(
        ctx(180_000_000, &swap.escrow_salt)?,
        ctx(180_000_000, &[0; 32])?
    );

    // Anybody can send the second transaction while the ticket is open, and refund it after it
    // expired. Only the key behind `cancel_hash` ends it earlier (`SettleAction::Cancel`). Do not
    // show `cancel_key` to anybody before that.
    let again = alice.derive_defi_ephemeral(swap.defi_nonce)?;
    assert_eq!(
        (again.escrow_salt, again.cancel_hash()),
        (swap.escrow_salt, swap.cancel_hash())
    );

    println!(
        "[custom_escrow_cpi] OK: escrow {escrow}, ticket {ticket}, {} accounts in the route",
        route.len()
    );
    Ok(())
}
