use audren_client::pda::{defi_ticket_pda, escrow_auth_pda};
use audren_client::AudrenWallet;
use audren_core::{DEFAULT_PROGRAM_ID, WSOL_MINT};
use audren_prover::{derive_asset_id, digest_to_bytes, hash_nullifier, sha256_slices, Kb};
use solana_address::Address;

/// Protocol-neutral Solana DeFi composition in Rust (zero aggregator or protocol lock-in):
/// - **Direct Escrow CPI (`0x05 ExecViaEscrowMasp` / `0x0D OpenDefiEscrow` -> `0x0E SettleDefiEscrow`)**:
///   for any Solana program whose authority signer is readonly (`is_writable = false`) — e.g.
///   DEX aggregators (Jupiter, bloXroute, Titan, DFlow, OKX, Bedrock), Kamino `KLend`, or custom routers.
/// - **Seed-Derived 2-Step Disposable Signer (`0x04 SpendMasp` -> Step A target IX -> Step B exact-balance `0x03 DepositMasp` + `CloseAccount`)**:
///   for Anchor protocols whose signer is `#[account(mut)]` and mints variable shares (e.g. Jupiter Lend Earn, Kamino `KVault`).
fn main() {
    let alice = AudrenWallet::from_seed(sha256_slices(&[b"ex/defi/alice"]));
    let pid = Address::new_from_array(DEFAULT_PROGRAM_ID);
    // Outbound DeFi escrows operate on SPL or compatible Token-2022 mints (wrap Native SOL to WSOL first).
    let src_spl = derive_asset_id(&WSOL_MINT);
    let dst_spl = derive_asset_id(&sha256_slices(&[b"ex/defi/custom_output_spl_mint"]));

    // Ephemeral unlinkable DeFi key + 146 B cold-recovery bundle + per-swap escrow & Heavy-DeFi Ticket PDAs
    let eph = alice
        .derive_defi_ephemeral([0x19; 12])
        .expect("derive ephemeral DeFi bundle");
    let nf1 = hash_nullifier(&alice.nk(), &[Kb(42); 8], 0);
    let nf1_bytes: [u8; 32] = digest_to_bytes(&nf1);

    let (escrow_pda, esc_bump) = escrow_auth_pda(&pid, 0, &nf1_bytes);
    let (ticket_pda, tkt_bump) = defi_ticket_pda(&pid, 0, &nf1_bytes);

    println!(
        "[rust custom_escrow_cpi] OK — src={:x?} dst={:x?} escrow={escrow_pda} (bump={esc_bump}) ticket={ticket_pda} (bump={tkt_bump}) ephPk={:02x?}",
        src_spl.map(|x| x.0),
        dst_spl.map(|x| x.0),
        &digest_to_bytes(&eph.ephem_pk)[..6]
    );
}
