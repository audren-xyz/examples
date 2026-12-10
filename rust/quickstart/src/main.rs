//! Audren Canonical 6-Building-Block Quickstart (Rust SDK — `audren-client`).
//!
//! Hash-based note ownership, hybrid post-quantum confidentiality for
//! supported recipient memos, and classical BLS12-381 spend soundness.
//!
//! Runs completely offline (zero RPC required) against `spec/test-vectors.json` and emits
//! 100% byte-for-byte identical canonical stdout across Rust, TypeScript, Swift, and Kotlin.

use std::path::PathBuf;
use std::str::FromStr;

use audren_client::{
    audren_circuits::{
        decode_joinsplit_witness_bytes,
        poseidon::fr_to_be_bytes,
    },
    audren_core::{
        instruction::{
            ASSET_MODE_PRIVATE, ASSET_MODE_PUBLIC, OPEN_PAGE_KIND_MEMO, VK_ID_DEFAULT,
        },
        layout::MEMO_ENTRY_WIRE_LEN,
        AUDREN_PROGRAM_ID, CLASSIC_TOKEN_PROGRAM_ID, PROTOCOL_VERSION, ROOT_RING_EPOCH,
        WSOL_MINT, XWING_CT_LEN,
    },
    balance_proof::{
        decode_balance_proof_header, derive_balance_proof_rpc_accounts,
        derive_gateway_holdings_challenge, encode_balance_proof_header,
        verify_threshold_balance_proof_crypto, BalanceProofVerifyExpectation,
    },
    instructions::{
        compute_soundness_canary_ctx, try_build_archive_root, try_build_deposit,
        try_build_open_page, try_build_register_kem_key, try_build_transact,
        try_compute_transact_ctx_hash, DepositParams, TransactParams, TransactPublicOutflow,
    },
    keys::{
        decode_payment_id_utf8, encode_payment_id, encrypt_note_memo_derand,
        try_decrypt_memo_entry, AudrenAddress, AudrenFullAddress, AudrenKeys,
        SelectiveDisclosureProof,
    },
    pda::{
        derive_ata, derive_escrow_pda, derive_guardian_pda, derive_kem_key_registry_pda,
        derive_nullifier_pda, derive_pool_pda, derive_rent_vault_pda,
        derive_root_checkpoint_pda, derive_roots_pda, derive_tree_pda, derive_unwrap_pda,
        derive_vault_auth_pda, derive_vault_guard_pda,
    },
    prover::AudrenProver,
    router::{DEFAULT_GATEWAY_URL, JUPITER_CPI_EXCLUDED_DEXES},
    store::CompactWalletStore,
};
use solana_address::Address;

const USDC_MINT_B58: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

fn decode_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn decode_hex_arr<const N: usize>(hex: &str) -> [u8; N] {
    decode_hex(hex).try_into().expect("exact hex array length")
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn find_vectors_path() -> PathBuf {
    if let Ok(dir) = std::env::var("AUDREN_REPO_DIR") {
        let p = PathBuf::from(dir).join("spec/test-vectors.json");
        if p.is_file() {
            return p;
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for rel in [
        "../../spec/test-vectors.json",
        "../../../audren/spec/test-vectors.json",
        "../../audren/spec/test-vectors.json",
    ] {
        let p = manifest_dir.join(rel);
        if p.is_file() {
            return p;
        }
    }
    panic!("spec/test-vectors.json not found; set AUDREN_REPO_DIR=/path/to/audren");
}

fn main() {
    let raw = std::fs::read_to_string(find_vectors_path()).expect("read spec/test-vectors.json");
    let v: serde_json::Value = serde_json::from_str(&raw).expect("parse JSON");
    assert_eq!(v["schema"].as_str().unwrap(), "audren-test-vectors/v2");

    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let token_prog = Address::new_from_array(CLASSIC_TOKEN_PROGRAM_ID);
    let wsol_mint = Address::new_from_array(WSOL_MINT);
    let usdc_mint = Address::from_str(USDC_MINT_B58).unwrap();
    let pool_id = 0u32;

    // 1. KEYS, DUAL ADDRESSES (aud1 / audpq1) & COMPLIANCE
    // TEST VECTOR ONLY: never use deterministic seeds in production; use OsRng.
    let alice_seed = decode_hex_arr::<32>(v["alice"]["seed_hex"].as_str().unwrap());
    let bob_seed = decode_hex_arr::<32>(v["bob"]["seed_hex"].as_str().unwrap());
    let alice = AudrenKeys::from_seed(&alice_seed).expect("alice keys");
    let alice_sub1 = AudrenKeys::derive_subaccount(&alice_seed, 1).expect("alice sub1");
    let bob = AudrenKeys::from_seed(&bob_seed).expect("bob keys");
    let sess0 = alice
        .derive_defi_session_keypair("kamino", 0)
        .expect("defi session 0");
    let sess0_addr = Address::new_from_array(sess0.pubkey);
    let alice_fvk = alice.full_viewing_key();
    let bob_fvk = bob.full_viewing_key();

    let alice_short = alice.address().encode().expect("encode aud1");
    let alice_full = alice.full_address().encode().expect("encode audpq1");
    let alice_sub1_short = alice_sub1.address().encode().expect("encode sub1 aud1");
    assert_eq!(alice_short, v["alice"]["short_address"].as_str().unwrap());
    assert_eq!(alice_full, v["alice"]["full_address"].as_str().unwrap());
    let parsed_short = AudrenAddress::decode(&alice_short).unwrap();
    let parsed_full = AudrenFullAddress::decode(&alice_full).unwrap();
    assert_eq!(parsed_short.spend_pk, alice.spend_pk);
    assert_eq!(parsed_full.xwing_pk, alice.xwing_pk);
    assert_eq!(
        sess0_addr.to_string(),
        v["alice_defi_session_0"]["pubkey_b58"].as_str().unwrap()
    );

    println!("[1/6 KEYS]");
    println!("  Program ID    : {program_id} (v{PROTOCOL_VERSION})");
    println!("  Alice aud1    : {alice_short}");
    println!(
        "  Alice audpq1  : {}... ({} chars, X-Wing 1,216 B)",
        &alice_full[..24],
        alice_full.len()
    );
    println!("  Subaccount #1 : {alice_sub1_short}");
    println!("  DeFi Session 0: {sess0_addr}");
    println!("  FVK nk        : {}", to_hex(&alice_fvk.nk));

    // 2. CANONICAL audren_pq1_* PDAs
    let (pool_pda, _) = derive_pool_pda(&program_id, pool_id);
    let (roots_pda, _) = derive_roots_pda(&program_id, pool_id);
    let (tree_pda, _) = derive_tree_pda(&program_id, pool_id);
    let (rent_vault_pda, _) = derive_rent_vault_pda(&program_id, pool_id);
    let (vault_auth_pda, _) = derive_vault_auth_pda(&program_id, pool_id);
    let (escrow5_pda, _) = derive_escrow_pda(&program_id, pool_id, 5);
    let (guardian_pda, _) = derive_guardian_pda(&program_id, pool_id);
    let (wsol_guard_pda, _) = derive_vault_guard_pda(&program_id, pool_id, &wsol_mint);
    let bob_kem_hash = decode_hex_arr::<32>(v["pdas"]["kem_key_hash_hex"].as_str().unwrap());
    let (kem_reg_pda, _) = derive_kem_key_registry_pda(&program_id, &bob_kem_hash);
    let cp_a_global = decode_hex_arr::<48>(v["pdas"]["checkpoint_a_global_hex"].as_str().unwrap());
    let cp_sha256 = decode_hex_arr::<32>(v["pdas"]["checkpoint_sha256_root_hex"].as_str().unwrap());
    let (checkpoint_pda, _) =
        derive_root_checkpoint_pda(&program_id, pool_id, VK_ID_DEFAULT, &cp_a_global, &cp_sha256);

    assert_eq!(pool_pda.to_string(), v["pdas"]["pool"]["address"].as_str().unwrap());
    assert_eq!(roots_pda.to_string(), v["pdas"]["roots"]["address"].as_str().unwrap());
    assert_eq!(tree_pda.to_string(), v["pdas"]["tree"]["address"].as_str().unwrap());
    assert_eq!(rent_vault_pda.to_string(), v["pdas"]["rent_vault"]["address"].as_str().unwrap());
    assert_eq!(vault_auth_pda.to_string(), v["pdas"]["vault_auth"]["address"].as_str().unwrap());
    assert_eq!(escrow5_pda.to_string(), v["pdas"]["escrow"]["address"].as_str().unwrap());
    assert_eq!(guardian_pda.to_string(), v["pdas"]["guardian"]["address"].as_str().unwrap());
    assert_eq!(wsol_guard_pda.to_string(), v["pdas"]["vault_guard_wsol"]["address"].as_str().unwrap());
    assert_eq!(kem_reg_pda.to_string(), v["pdas"]["kem_key_registry"]["address"].as_str().unwrap());
    assert_eq!(checkpoint_pda.to_string(), v["pdas"]["root_checkpoint"]["address"].as_str().unwrap());

    println!("[2/6 PDAs & LAYOUTS]");
    println!("  Pool #0 PDA   : {pool_pda}");
    println!("  Roots PDA     : {roots_pda}");
    println!("  Tree PDA      : {tree_pda}");
    println!("  RentVault PDA : {rent_vault_pda}");
    println!("  Vault Auth    : {vault_auth_pda}");
    println!("  Escrow #5 PDA : {escrow5_pda}");
    println!("  Guardian PDA  : {guardian_pda}");
    println!("  WSOL Guard PDA: {wsol_guard_pda}");
    println!("  KEM Registry  : {kem_reg_pda}");
    println!("  RootCheckpoint: {checkpoint_pda}");

    // 3. HYBRID PQ X-WING MEMOS, SELF MEMOS & ZERO-INDEXER COMPACT STORE
    let eseed = decode_hex_arr::<64>(v["xwing_memos"]["kem_eseed_hex"].as_str().unwrap());
    let payment_id = encode_payment_id("INV-2026-V2").unwrap();
    let xw_memo = encrypt_note_memo_derand(
        &bob.full_address(),
        2_500_000,
        &WSOL_MINT,
        &payment_id,
        &eseed,
    )
    .expect("X-Wing memo encrypt");
    assert_eq!(
        to_hex(&xw_memo.memo_entry),
        v["xwing_memos"]["xwing_memo_entry_hex"].as_str().unwrap()
    );
    assert_eq!(
        to_hex(&xw_memo.kem_ct),
        v["xwing_memos"]["kem_ct_hex"].as_str().unwrap()
    );
    let dec_xw = try_decrypt_memo_entry(
        &bob_fvk,
        &xw_memo.memo_entry,
        Some(&xw_memo.kem_ct),
        false,
        false,
    )
    .expect("Bob FVK X-Wing decrypt");
    assert_eq!(dec_xw.amount, 2_500_000);
    assert_eq!(decode_payment_id_utf8(&dec_xw.payment_id).as_deref(), Some("INV-2026-V2"));

    let self_memo_entry =
        decode_hex_arr::<MEMO_ENTRY_WIRE_LEN>(v["xwing_memos"]["self_memo_entry_hex"].as_str().unwrap());
    let dec_self = try_decrypt_memo_entry(&alice_fvk, &self_memo_entry, None, false, false)
        .expect("Alice FVK self-memo decrypt");
    assert_eq!(dec_self.amount, 750_000);

    let nf_sample = decode_hex_arr::<32>(v["pdas"]["nullifier_hex"].as_str().unwrap());
    let (nf_pda, _) = derive_nullifier_pda(&program_id, pool_id, &nf_sample);
    let (unwrap_pda, _) = derive_unwrap_pda(&program_id, pool_id, &nf_sample);
    let store = CompactWalletStore::new(pool_id, 0);
    assert_eq!(store.pool_id, 0);

    println!("[3/6 X-WING MEMOS & COMPACT STORE]");
    println!(
        "  X-Wing Memo   : {}... ({} B + {} B KEM) -> decrypted {} lamports (INV-2026-V2)",
        &to_hex(&xw_memo.memo_entry)[..16],
        MEMO_ENTRY_WIRE_LEN,
        XWING_CT_LEN,
        dec_xw.amount
    );
    println!(
        "  Self Memo     : {}... ({} B, 0 KEM) -> decrypted {} lamports",
        &to_hex(&self_memo_entry)[..16],
        MEMO_ENTRY_WIRE_LEN,
        dec_self.amount
    );
    println!("  Nullifier PDA : {nf_pda}");
    println!("  Unwrap PDA    : {unwrap_pda}");
    println!("  CompactStore  : initialized (pool_id={}, indexer=none)", store.pool_id);

    // 4. BLS12-381 GROTH16 PROVER & INSTRUCTIONS (0x10..=0x19)
    let memos_2 = [&xw_memo.memo_entry[..], &self_memo_entry[..]].concat();
    let ctx_priv = try_compute_transact_ctx_hash(
        &program_id,
        pool_id,
        VK_ID_DEFAULT,
        0b011,
        0b001,
        ASSET_MODE_PRIVATE,
        false,
        &[0u8; 32],
        &[0u8; 32],
        &[0u8; 32],
        0,
        0,
        &memos_2,
    )
    .expect("private ctx_hash");
    assert_eq!(
        to_hex(&fr_to_be_bytes(&ctx_priv)),
        v["context_and_instructions"]["transact_private_ctx_hex"].as_str().unwrap()
    );

    let wsol_asset = decode_hex_arr::<32>(v["poseidon2"]["asset_id_wsol_hex"].as_str().unwrap());
    let ctx_pub = try_compute_transact_ctx_hash(
        &program_id,
        pool_id,
        VK_ID_DEFAULT,
        0,
        0,
        ASSET_MODE_PUBLIC,
        true,
        &[0x77u8; 32],
        &[0x88u8; 32],
        &wsol_asset,
        900_000,
        10_000,
        &[],
    )
    .expect("public ctx_hash");
    assert_eq!(
        to_hex(&fr_to_be_bytes(&ctx_pub)),
        v["context_and_instructions"]["transact_public_ctx_hex"].as_str().unwrap()
    );

    let canary_ctx = compute_soundness_canary_ctx(&program_id, pool_id, VK_ID_DEFAULT);
    assert_eq!(
        to_hex(&canary_ctx),
        v["context_and_instructions"]["canary_ctx_hex"].as_str().unwrap()
    );

    // Real 192-byte BLS12-381 Groth16 proof verified byte-for-byte against spec/test-vectors.json
    let witness_bytes = decode_hex(v["groth16_abi"]["witness_hex"].as_str().unwrap());
    let prove_seed = decode_hex_arr::<32>(v["groth16_abi"]["prove_seed_hex"].as_str().unwrap());
    let circuit = decode_joinsplit_witness_bytes(&witness_bytes).expect("decode witness");
    let prover = AudrenProver::from_canonical_pk();
    let proved = prover
        .try_prove_with_seed(circuit, prove_seed)
        .expect("BLS12-381 Groth16 prove");
    assert_eq!(
        to_hex(&proved.proof_192),
        v["groth16_abi"]["proof_192_hex"].as_str().unwrap()
    );
    assert_eq!(to_hex(&proved.nf0), v["groth16_abi"]["nf0_hex"].as_str().unwrap());

    let open_ix = try_build_open_page(
        program_id,
        sess0_addr,
        OPEN_PAGE_KIND_MEMO,
        pool_id,
        1,
        50_000,
    )
    .expect("OpenPage ix");
    assert_eq!(
        to_hex(&open_ix.data),
        v["context_and_instructions"]["open_page_memo_data_hex"].as_str().unwrap()
    );

    let vault_wsol_ata = derive_ata(&vault_auth_pda, &token_prog, &wsol_mint);
    let user_pre = fr_to_be_bytes(&audren_client::audren_circuits::note::compute_deposit_user_pre(
        audren_client::audren_circuits::poseidon::fr_from_be_bytes_strict(&xw_memo.stealth_owner)
            .expect("stealth_owner fr"),
        audren_client::audren_circuits::poseidon::fr_from_be_bytes_strict(&xw_memo.blinding)
            .expect("blinding fr"),
    ));
    let dep_ix = try_build_deposit(&DepositParams {
        program_id,
        depositor: sess0_addr,
        pool_id,
        mint: wsol_mint,
        source_account: sess0_addr,
        vault_ata: vault_wsol_ata,
        token_program: token_prog,
        amount: 2_500_000,
        user_pre,
        memo_106: xw_memo.memo_entry,
        kem_ct: Some(xw_memo.kem_ct),
        native_sol: true,
        fee_from_amount: false,
        dynamic_memo: false,
        separate_rent_payer: None,
        bundle_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        kem_seq: Some(0),
        next_bundle_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        hook_accounts: vec![],
    })
    .expect("Deposit ix");

    let reg_kem_ix =
        try_build_register_kem_key(program_id, sess0_addr, &bob.xwing_pk).expect("RegisterKemKey");

    // Verify the proved witness ctx_hash matches the EXACT Transact withdrawal instruction built below.
    let tx_withdraw_ctx = try_compute_transact_ctx_hash(
        &program_id,
        pool_id,
        VK_ID_DEFAULT,
        0,
        0,
        ASSET_MODE_PUBLIC,
        true,
        &sess0_addr.to_bytes(),
        &[0u8; 32],
        &wsol_asset,
        10_000_000,
        0,
        &[],
    )
    .expect("withdraw ctx_hash");
    assert_eq!(
        fr_to_be_bytes(&tx_withdraw_ctx).as_slice(),
        &witness_bytes[1744..1776],
        "Transact proof witness ctx_hash must match exact withdrawal instruction terms"
    );

    let tx_ix = try_build_transact(&TransactParams {
        program_id,
        payer: sess0_addr,
        pool_id,
        vk_id: VK_ID_DEFAULT,
        output_mask: 0,
        kem_mask: 0,
        root_ring_kind: ROOT_RING_EPOCH,
        root_ring_idx: 0,
        proof_192: proved.proof_192,
        nf0: proved.nf0,
        nf1: proved.nf1,
        cm0: proved.cm0,
        cm1: proved.cm1,
        cm2: proved.cm2,
        b_inner: proved.b_inner,
        public_amount_out: 10_000_000,
        relayer_fee_amount: 0,
        memos: vec![],
        kem_cts: vec![],
        bundle_seq: 0,
        sibling_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        nf_page_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_sibling_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        next_nf_seq: None,
        public_outflow: Some(TransactPublicOutflow {
            mint: wsol_mint,
            vault_ata: vault_wsol_ata,
            token_program: token_prog,
            recipient: sess0_addr,
            relayer_fee_recipient: Address::new_from_array([0u8; 32]),
            unwrap_wsol: true,
        }),
        hook_accounts: vec![],
    })
    .expect("Transact ix");

    let archive_ix = try_build_archive_root(
        program_id,
        sess0_addr,
        pool_id,
        VK_ID_DEFAULT,
        ROOT_RING_EPOCH,
        0,
        cp_a_global,
        cp_sha256,
    )
    .expect("ArchiveRoot ix");
    assert_eq!(
        to_hex(&archive_ix.data),
        v["context_and_instructions"]["archive_root_data_hex"].as_str().unwrap()
    );

    println!("[4/6 BLS12-381 GROTH16 & INSTRUCTIONS]");
    println!("  OpenPage      : {} B (tag=0x{:02x}, memo page)", open_ix.data.len(), open_ix.data[0]);
    println!(
        "  Deposit       : {} B (tag=0x{:02x}, native_sol=true, xwing_kem=true)",
        dep_ix.data.len(),
        dep_ix.data[0]
    );
    println!(
        "  RegisterKemKey: {} B (tag=0x{:02x}, xwing_pk=1216 B)",
        reg_kem_ix.data.len(),
        reg_kem_ix.data[0]
    );
    println!(
        "  Transact      : {} B (tag=0x{:02x}, ring={}:0, proof={} B BLS12-381 Groth16, 1 Tx v1)",
        tx_ix.data.len(),
        tx_ix.data[0],
        ROOT_RING_EPOCH,
        proved.proof_192.len()
    );
    println!(
        "  ArchiveRoot   : {} B (tag=0x{:02x}, dual-root checkpoint)",
        archive_ix.data.len(),
        archive_ix.data[0]
    );
    println!("  ctx_hash priv : {}", to_hex(&fr_to_be_bytes(&ctx_priv)));
    println!("  ctx_hash pub  : {}", to_hex(&fr_to_be_bytes(&ctx_pub)));
    println!("  ctx_hash cnry : {}", to_hex(&canary_ctx));

    // 5. DISCLOSURE & COMPLIANCE (MODES 1, 2, 3)
    let (m1_pool_id, mut sd) = SelectiveDisclosureProof::from_canonical_json(
        v["modes_1_and_3"]["mode1_receipt_json"].as_str().unwrap(),
    )
    .expect("parse canonical Mode 1 receipt");
    assert_eq!(m1_pool_id, pool_id);
    let leaf0 = decode_hex_arr::<32>(v["forest"]["inserted_leaves_hex"][0].as_str().unwrap());
    assert!(sd.verify_against_onchain_bundle(&leaf0, None));
    sd.amount += 1;
    assert!(!sd.verify_against_onchain_bundle(&leaf0, None));

    let bp_header = v["modes_1_and_3"]["mode3_header"].as_str().unwrap();
    let bp_proof = decode_balance_proof_header(bp_header).expect("decode Mode 3 header");
    assert_eq!(encode_balance_proof_header(&bp_proof).unwrap(), bp_header);
    let bp_domain = v["modes_1_and_3"]["mode3_verifier_domain"].as_str().unwrap();
    let bp_challenge = derive_gateway_holdings_challenge(bp_domain, &WSOL_MINT, 0).unwrap();
    assert_eq!(
        to_hex(&bp_challenge),
        v["modes_1_and_3"]["mode3_challenge_hex"].as_str().unwrap()
    );
    let mut bp_exp = BalanceProofVerifyExpectation::new(WSOL_MINT, 10_000_000, bp_domain, bp_challenge);
    bp_exp.now_unix_override = Some(1_800_000_000);
    bp_exp.require_expiry = true;
    let bp_summary =
        verify_threshold_balance_proof_crypto(&bp_proof, &bp_exp).expect("Mode 3 crypto verify");
    let bp_rpc = derive_balance_proof_rpc_accounts(&bp_summary);
    assert_eq!(bp_rpc.roots_pda, roots_pda);
    assert_eq!(bp_rpc.nullifier_pdas.len(), 1);

    println!("[5/6 DISCLOSURE & COMPLIANCE]");
    println!("  Mode 1 proof  : verified against canonical test-vector bundle leaf (tampered rejected)");
    println!("  Mode 2 FVK    : read-only (spend_pk + nk + xwing_seed, zero spend authority)");
    println!(
        "  Mode 3 proof  : offline BLS12-381 ZK >= {} lamports verified (header {} B, {} nullifier)",
        bp_summary.proven_threshold,
        bp_header.len(),
        bp_rpc.nullifier_pdas.len()
    );

    // 6. GATEWAY & ESCROW CPI
    let escrow_usdc_ata = derive_ata(&escrow5_pda, &token_prog, &usdc_mint);
    let escrow_wsol_ata = derive_ata(&escrow5_pda, &token_prog, &wsol_mint);

    println!("[6/6 GATEWAY & ESCROW CPI]");
    println!("  Default gateway : {DEFAULT_GATEWAY_URL}");
    println!("  Escrow #5 ATAs: usdc={escrow_usdc_ata}, wsol={escrow_wsol_ata}");
    println!("  Excluded DEXes: {}", JUPITER_CPI_EXCLUDED_DEXES.join(","));
}
