use audren_client::pda::{escrow_pda, pool_pda, vault_auth_pda};
use audren_core::{DEFAULT_PROGRAM_ID, ESCROW_FLAG_FEE_ON_OUTPUT, ESCROW_FLAG_HAS_FEE, ESCROW_FLAG_REFUND_LEFTOVER};
use solana_address::Address;

fn main() {
    let pid = Address::new_from_array(DEFAULT_PROGRAM_ID);
    let (pool, _) = pool_pda(&pid);
    let (va, _) = vault_auth_pda(&pid);
    let (esc7, eb7) = escrow_pda(&pid, 7);
    let flags = ESCROW_FLAG_HAS_FEE | ESCROW_FLAG_FEE_ON_OUTPUT | ESCROW_FLAG_REFUND_LEFTOVER;
    println!("0x0A ExecViaEscrow shard #7 ready: pool={pool} vault_auth={va} escrow={esc7} (bump={eb7}, flags=0x{flags:02x})");
}
