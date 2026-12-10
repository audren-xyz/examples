//! Audren Offline Solana Transaction v1 (`0x81`) Zero-Crank Shielded Deposit Wire Builder (Rust SDK — `audren-client`).
//!
//! Hash-based note ownership, hybrid post-quantum confidentiality for
//! supported recipient memos, and classical BLS12-381 spend soundness.
//!
//! Compiles and signs a canonical Solana Transaction v1 (`0x81`, `4,096 B`, inline `TransactionConfig`)
//! with calibrated tight Compute Unit limits (`recommended_cu_limit_deposit`), automatically
//! prepending idempotent `OpenPage` (`0x11`) pre-instructions at page rollover and per-kind lookahead
//! (`286/318` bundle & subroot, `47/53` sibling, `72/80` memo, `540/600` nullifier, `6/9` KEM)
//! via `build_auto_open_page_ixs_with_options` ahead of unified `Deposit` (`0x12`,
//! `DEPOSIT_FLAG_NATIVE_SOL` -> atomic `SyncNative` WSOL + inline `GlobalRootHistory` update for
//! instant spendability upon confirmation with zero cranks).
//!
//! Optionally pass `AUDREN_KEYPAIR_PATH="<path-to-solana-signer-file>"` to sign with an existing
//! Solana JSON keypair; otherwise a fresh ephemeral Ed25519 keypair is generated offline.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;

use audren_client::{
    audren_circuits::{
        note::compute_deposit_user_pre,
        poseidon::{fr_from_be_bytes_strict, fr_to_be_bytes},
    },
    audren_core::{
        instruction::OPEN_PAGE_WIRE_LEN,
        layout::{MEMO_PAYMENT_ID_LEN, TreeStateHeader},
        AUDREN_PROGRAM_ID, CLASSIC_TOKEN_PROGRAM_ID, FOREST_HEIGHT, PROTOCOL_VERSION, WSOL_MINT,
    },
    instructions::{
        build_auto_open_page_ixs_with_options, compute_page_rollovers,
        recommended_cu_limit_deposit, try_build_deposit, AudrenInstruction, DepositParams,
    },
    keys::{encrypt_self_note_memo_with_payment_id, AudrenKeys},
    pda::{
        derive_ata, derive_pool_pda, derive_rent_vault_pda, derive_roots_pda, derive_tree_pda,
        derive_vault_auth_pda,
    },
};
use base64::Engine as _;
use rand::RngCore;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{
    v1::{Message as V1Message, TransactionConfig},
    Hash, VersionedMessage,
};
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;

fn to_sol_ix(ix: AudrenInstruction) -> Instruction {
    Instruction {
        program_id: Address::new_from_array(ix.program_id),
        accounts: ix
            .accounts
            .into_iter()
            .map(|a| AccountMeta {
                pubkey: Address::new_from_array(a.pubkey),
                is_signer: a.is_signer,
                is_writable: a.is_writable,
            })
            .collect(),
        data: ix.data,
    }
}

fn compile_v1_tx(
    payer: &Keypair,
    recent_blockhash: Hash,
    ixs: &[Instruction],
    cu_limit: u32,
) -> Vec<u8> {
    let config = TransactionConfig {
        compute_unit_limit: Some(cu_limit),
        loaded_accounts_data_size_limit: Some(64 * 1024 * 1024),
        priority_fee: Some(1_000),
        heap_size: None,
    };
    let msg = V1Message::try_compile_with_config(&payer.pubkey(), ixs, recent_blockhash, config)
        .expect("compile Solana Transaction v1 (0x81)");
    let tx = VersionedTransaction::try_new(VersionedMessage::V1(msg), &[payer]).expect("sign v1 tx");
    wincode::serialize(&tx).expect("serialize v1 wire bytes")
}

fn load_or_generate_payer() -> (Keypair, &'static str) {
    if let Ok(kp_path) = std::env::var("AUDREN_KEYPAIR_PATH") {
        let kp_bytes: Vec<u8> =
            serde_json::from_str(&fs::read_to_string(&kp_path).expect("read keypair"))
                .expect("parse keypair JSON");
        return (
            Keypair::try_from(kp_bytes.as_slice()).expect("valid keypair"),
            "AUDREN_KEYPAIR_PATH",
        );
    }
    (Keypair::new(), "ephemeral offline keypair")
}

fn decode_hex_32(input: &str) -> Result<[u8; 32], Box<dyn Error>> {
    let s = input.trim();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("AUDREN_SEED_HEX must be a 64-character ASCII hex string".into());
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| "AUDREN_SEED_HEX contains invalid hex characters")?;
    }
    Ok(out)
}

fn main() -> Result<(), Box<dyn Error>> {
    let (payer, payer_source) = load_or_generate_payer();
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let token_prog = Address::new_from_array(CLASSIC_TOKEN_PROGRAM_ID);
    let wsol_mint = Address::new_from_array(WSOL_MINT);
    let pool_id = 0u32;

    let (seed, seed_source) = if let Ok(hex_seed) = std::env::var("AUDREN_SEED_HEX") {
        (decode_hex_32(&hex_seed)?, "AUDREN_SEED_HEX")
    } else {
        let mut s = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut s);
        eprintln!(
            "WARNING [OFFLINE DEMO ONLY]: AUDREN_SEED_HEX is not set; using an ephemeral random Audren seed that is discarded on exit. Do NOT broadcast deposits to this address unless you persist AUDREN_SEED_HEX."
        );
        (s, "ephemeral demo seed (OFFLINE ONLY)")
    };
    let alice = AudrenKeys::from_seed(&seed)?;
    let alice_fvk = alice.full_viewing_key();
    println!("Audren owner seed source: {seed_source}");

    let (pool_pda, _) = derive_pool_pda(&program_id, pool_id);
    let (roots_pda, _) = derive_roots_pda(&program_id, pool_id);
    let (tree_pda, tree_bump) = derive_tree_pda(&program_id, pool_id);
    let (_rent_vault_pda, rent_bump) = derive_rent_vault_pda(&program_id, pool_id);
    let (vault_auth_pda, _) = derive_vault_auth_pda(&program_id, pool_id);
    let vault_wsol_ata = derive_ata(&vault_auth_pda, &token_prog, &wsol_mint);

    // Simulate a physically reachable Pool #0 TreeState within epoch 0 at 90%+ lookahead
    // (305 deposits + 5 two-output private transfers = 310 bundles in BundlePage #0 [>= 286/318],
    // 5 siblings [only Transact/ExecViaEscrow append siblings; Deposits append none],
    // 315 memos [page 3 offset 75 >= 72/80], 10 nullifiers, epoch-0 pre-rollover stable state)
    // with canonical Regular Redundant Binary Forest digits reconciling to `310` bundles.
    let mut digits = [0u8; FOREST_HEIGHT];
    let mut subroot_count = 0u64;
    for _ in 0..310u64 {
        if let Some(lowest_two) = digits.iter().position(|&d| d == 2) {
            digits[lowest_two] = 0;
            digits[lowest_two + 1] += 1;
            if lowest_two == 7 {
                subroot_count += 1;
            }
        }
        digits[0] += 1;
    }
    let tree = TreeStateHeader {
        version: PROTOCOL_VERSION,
        bump: tree_bump,
        rent_bump,
        pool_id,
        next_bundle_index: 310,
        next_sibling_index: 5,
        next_memo_index: 315,
        next_kem_index: 0,
        nf_count: 10,
        subroot_count,
        stable_epoch_id: 0,
        stable_bundle_index: 0,
        digits,
        stable_digits: [0u8; FOREST_HEIGHT],
    };
    let existing_pages = BTreeSet::new();
    let roll = compute_page_rollovers(&tree, 1, 0, 1, 0, 0, true);
    let auto_open_ixs = build_auto_open_page_ixs_with_options(
        program_id,
        payer.pubkey(),
        pool_id,
        &tree,
        1,
        0,
        1,
        0,
        0,
        &existing_pages,
        true,
        50_000,
    )?;

    let amount = 1_000_000u64;
    let enc = encrypt_self_note_memo_with_payment_id(
        &alice_fvk,
        amount,
        &WSOL_MINT,
        &[0u8; MEMO_PAYMENT_ID_LEN],
        &mut rand::rngs::OsRng,
    )?;
    let stealth = fr_from_be_bytes_strict(&enc.stealth_owner).unwrap();
    let blinding = fr_from_be_bytes_strict(&enc.blinding).unwrap();
    let user_pre = fr_to_be_bytes(&compute_deposit_user_pre(stealth, blinding));

    let mut ixs: Vec<Instruction> = auto_open_ixs.into_iter().map(to_sol_ix).collect();
    let auto_open_count = ixs.len();
    assert!(auto_open_count >= 1, "expected >= 1 lookahead OpenPage ix");
    assert_eq!(
        ixs[0].data.len(),
        OPEN_PAGE_WIRE_LEN,
        "OpenPage must use canonical 22 B wire layout with max_payer_deficit"
    );
    let deposit_ix = try_build_deposit(&DepositParams {
        program_id,
        depositor: payer.pubkey(),
        pool_id,
        mint: wsol_mint,
        source_account: payer.pubkey(),
        vault_ata: vault_wsol_ata,
        token_program: token_prog,
        amount,
        user_pre,
        memo_106: enc.memo_entry,
        kem_ct: None,
        native_sol: true,
        fee_from_amount: false,
        dynamic_memo: false,
        separate_rent_payer: None,
        bundle_seq: roll.bundle_seq,
        subroot_seq: roll.subroot_seq,
        memo_seq: roll.memo_seq,
        kem_seq: None,
        next_bundle_seq: roll.next_bundle_seq,
        next_memo_seq: roll.next_memo_seq,
        next_kem_seq: None,
        hook_accounts: vec![],
    })?;
    ixs.push(to_sol_ix(deposit_ix));

    let cu_limit = recommended_cu_limit_deposit(false, auto_open_count);
    let wire = compile_v1_tx(&payer, Hash::default(), &ixs, cu_limit);
    assert_eq!(wire[0], 0x81, "Solana Transaction v1 wire packet must begin with 0x81");
    let b64 = base64::engine::general_purpose::STANDARD.encode(&wire);

    println!("Payer           : {} ({payer_source})", payer.pubkey());
    println!("Program ID      : {program_id} (v{PROTOCOL_VERSION})");
    println!("Pool #0 PDA     : {pool_pda}");
    println!("Roots PDA       : {roots_pda} (inline GlobalRootHistory, 0 cranks)");
    println!("Tree PDA        : {tree_pda} (unified H=26 Redundant Binary Forest)");
    println!("Vault WSOL ATA  : {vault_wsol_ata}");
    println!("Alice aud1      : {}", alice.address().encode()?);
    println!("Auto-OpenPage   : {auto_open_count} pre-ix(s) | Tight CU Limit: {cu_limit}");
    println!("V1 Tx Wire Size : {} bytes (0x{:02x} prefix)", wire.len(), wire[0]);
    println!("Payload Preview : {}...", &b64[..40]);
    Ok(())
}
