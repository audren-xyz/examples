//! Audren Vendor-Neutral Custom Protocol CPI Example (Rust):
//!   1. Outbound arbitrary Solana program CPI via `ExecViaEscrow` (`0x15`, zero Jupiter/Kamino coupling)
//!      with real native BLS12-381 Groth16 proving (`AudrenProver::from_canonical_pk`) and
//!      `EXEC_FLAG_REFUND_LEFTOVER`.
//!   2. Inbound `#![no_std]` Solana program CPI wire encoding via `audren-cpi` (`default-features = false`)
//!      for `Deposit` (`0x12`) with `SEPARATE_RENT_PAYER` (`0x10`) + `DYNAMIC_MEMO` (`0x20`) +
//!      `KEM_CAPSULE` (`0x40`, 1,120 B X-Wing ciphertext).
//!
//! Hash-based note ownership, hybrid post-quantum confidentiality for
//! supported recipient memos, and classical BLS12-381 spend soundness.

use std::error::Error;

use ark_bls12_381::Fr;
use audren_client::{
    audren_circuits::{
        joinsplit::{
            ExecOutputParams, JoinSplitInputWitness, JoinSplitOutputWitness,
            JoinSplitRedundantForestCircuit,
        },
        merkle::RedundantForest,
        note::{
            compute_deposit_bundle, compute_deposit_user_pre, compute_real_nullifier,
            derive_asset_id, derive_stealth_owner,
        },
        poseidon::{fr_from_be_bytes_strict, fr_to_be_bytes},
    },
    audren_core::{
        instruction::{
            DEPOSIT_FLAG_DYNAMIC_MEMO, DEPOSIT_FLAG_KEM_CAPSULE,
            DEPOSIT_FLAG_SEPARATE_RENT_PAYER, TAG_EXEC_VIA_ESCROW, VK_ID_DEFAULT,
        },
        AUDREN_PROGRAM_ID, CLASSIC_TOKEN_PROGRAM_ID, ROOT_RING_SLOT, WSOL_MINT, XWING_CT_LEN,
    },
    instructions::{
        recommended_cu_limit_exec_via_escrow, try_build_exec_via_escrow,
        try_compute_exec_ctx_hash, AudrenAccountMeta, ExecCtxWritableAccounts,
        ExecViaEscrowOptions, ExecViaEscrowParams,
    },
    keys::{
        derive_refund_blinding, prepare_dynamic_note_memo, prepare_dynamic_self_note_memo,
        AudrenKeys,
    },
    pda::{derive_ata, derive_escrow_pda},
    prover::AudrenProver,
    router::prepare_exec_via_escrow_action,
};
use audren_cpi::wire::{encode_deposit_data, DEPOSIT_BASE_WIRE_LEN};
use rand::{rngs::StdRng, SeedableRng};
use solana_address::Address;

fn main() -> Result<(), Box<dyn Error>> {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let token_prog = Address::new_from_array(CLASSIC_TOKEN_PROGRAM_ID);
    let wsol_mint = Address::new_from_array(WSOL_MINT);
    let usdc_mint: Address = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v".parse()?;
    let pool_id = 0u32;
    let shard_id = 3u8;

    // -------------------------------------------------------------------------
    // PART 1: Outbound Arbitrary Custom Program CPI (`ExecViaEscrow` 0x15)
    // -------------------------------------------------------------------------
    let custom_program = Address::new_from_array([0x5au8; 32]);
    let custom_pool_state = Address::new_from_array([0x5bu8; 32]);
    let custom_in_vault = Address::new_from_array([0x5du8; 32]);
    let custom_out_vault = Address::new_from_array([0x5eu8; 32]);
    let payer = Address::new_from_array([0x31u8; 32]);

    let (escrow_pda, _) = derive_escrow_pda(&program_id, pool_id, shard_id);
    let escrow_wsol_ata = derive_ata(&escrow_pda, &token_prog, &wsol_mint);
    let escrow_usdc_ata = derive_ata(&escrow_pda, &token_prog, &usdc_mint);

    let custom_accounts = vec![
        AudrenAccountMeta::readonly(token_prog, false),
        AudrenAccountMeta::writable(custom_pool_state, false),
        AudrenAccountMeta::writable(custom_in_vault, false),
        AudrenAccountMeta::writable(custom_out_vault, false),
        AudrenAccountMeta::writable(escrow_wsol_ata, false),
        AudrenAccountMeta::writable(escrow_usdc_ata, false),
        AudrenAccountMeta::readonly(escrow_pda, true),
    ];
    let custom_ix_data = vec![0x11, 0x22, 0x33, 0x44, 0x00, 0xe1, 0xf5, 0x05, 0, 0, 0, 0];

    let options = ExecViaEscrowOptions {
        refund_leftover: true,
        ..Default::default()
    };
    let prepared = prepare_exec_via_escrow_action(
        &program_id,
        pool_id,
        shard_id,
        &custom_program,
        &wsol_mint,
        Some(&usdc_mint),
        &token_prog,
        Some(&token_prog),
        options,
        &custom_accounts,
        Some(&payer),
        None,
        &[],
    )?;
    assert!(
        prepared.router_accounts.iter().all(|a| !a.is_signer),
        "outer ExecViaEscrow router_accounts must carry zero signers"
    );
    let escrow_in_slot = prepared
        .escrow_in_ata
        .ok_or("missing canonical escrow_in_ata")?;
    let escrow_out_slot = prepared
        .escrow_out_ata
        .ok_or("missing canonical escrow_out_ata")?;

    // Deterministic offline test seed & RNG (use OsRng in production!)
    let keys = AudrenKeys::from_seed(&[0x71u8; 32])?;
    let fvk = keys.full_viewing_key();
    let mut demo_rng = StdRng::from_seed([0x44u8; 32]);
    let amount_in = 100_000_000u64;
    let min_amount_out = 12_000_000u64;

    let asset_wsol = derive_asset_id(&WSOL_MINT);
    let asset_usdc = derive_asset_id(&usdc_mint.to_bytes());
    let deposit_tweak =
        fr_from_be_bytes_strict(&[0x11u8; 32]).ok_or("invalid deposit_tweak scalar")?;
    let deposit_blinding =
        fr_from_be_bytes_strict(&[0x12u8; 32]).ok_or("invalid deposit_blinding scalar")?;
    let spend_sk_fr = keys.spend_sk_fr()?;
    let spend_pk_fr = keys.spend_pk_fr()?;
    let nk_fr = keys.nk_fr()?;

    let deposit_owner = derive_stealth_owner(spend_pk_fr, deposit_tweak);
    let deposit_user_pre = compute_deposit_user_pre(deposit_owner, deposit_blinding);
    let deposit_bundle = compute_deposit_bundle(deposit_user_pre, asset_wsol, amount_in, 0);

    let mut forest = RedundantForest::new();
    forest
        .append(deposit_bundle)
        .map_err(|e| format!("forest append failed: {e}"))?;
    let merkle_path = forest
        .witness(0)
        .ok_or("failed to compute Merkle witness for bundle 0")?;
    let nf0 = fr_to_be_bytes(&compute_real_nullifier(nk_fr, deposit_bundle, 0));

    let dyn_out = prepare_dynamic_self_note_memo(&fvk, &mut demo_rng)?;
    let rfd_blinding = derive_refund_blinding(&dyn_out.blinding);
    let zero_key = [0u8; 32];

    let writable_ctx = ExecCtxWritableAccounts {
        payer: Some(payer),
        escrow_in_ata: Some(escrow_in_slot),
        escrow_out_ata: Some(escrow_out_slot),
        vault_in_ata: Some(prepared.vault_in_ata),
        vault_out_ata: Some(prepared.vault_out_ata),
        extra_writable: vec![],
    };

    let ctx_hash = try_compute_exec_ctx_hash(
        &program_id,
        pool_id,
        VK_ID_DEFAULT,
        shard_id,
        0,
        options,
        false,
        &fr_to_be_bytes(&asset_wsol),
        amount_in,
        0,
        &zero_key,
        &fr_to_be_bytes(&asset_usdc),
        min_amount_out,
        &custom_program,
        &prepared.router_accounts,
        &writable_ctx,
        &dyn_out.stealth_owner,
        &dyn_out.blinding,
        &rfd_blinding,
        &dyn_out.dyn_memo_head,
        &dyn_out.dyn_mask_72,
        &custom_ix_data,
        &[],
    )?;

    let circuit = JoinSplitRedundantForestCircuit {
        peaks: forest.peaks.to_vec(),
        tx_asset_id: asset_wsol,
        public_asset_id: asset_wsol,
        public_amount_out: amount_in,
        relayer_fee_amount: 0,
        ctx_hash,
        omit_nf1: true,
        exec_params: Some(ExecOutputParams {
            out_asset_id: asset_usdc,
            out_stealth_owner: fr_from_be_bytes_strict(&dyn_out.stealth_owner)
                .ok_or("invalid out_stealth_owner")?,
            out_blinding: fr_from_be_bytes_strict(&dyn_out.blinding)
                .ok_or("invalid out_blinding")?,
            rfd_blinding: fr_from_be_bytes_strict(&rfd_blinding)
                .ok_or("invalid rfd_blinding")?,
        }),
        canary_flag: Fr::from(0u64),
        inputs: [
            JoinSplitInputWitness {
                spend_sk: spend_sk_fr,
                tweak: deposit_tweak,
                asset_id: asset_wsol,
                amount: amount_in,
                blinding: deposit_blinding,
                is_dummy: false,
                bundle_kind: 0,
                slot_in_bundle: 0,
                bundle_index: 0,
                sib_a: Fr::from(0u64),
                sib_b: Fr::from(0u64),
                sib_c: Fr::from(0u64),
                producer_nf0: Fr::from(0u64),
                exec_other_out_amount: 0,
                exec_other_rfd_amount: 0,
                merkle_path,
            },
            JoinSplitInputWitness::dummy(spend_sk_fr, asset_wsol, Fr::from(0x5555u64)),
        ],
        outputs: [
            JoinSplitOutputWitness::inactive(asset_wsol),
            JoinSplitOutputWitness::inactive(asset_wsol),
            JoinSplitOutputWitness::inactive(asset_wsol),
        ],
    };

    let prover = AudrenProver::from_canonical_pk();
    let proved = prover.try_prove_with_seed(circuit, [0x99u8; 32])?;
    assert_eq!(proved.nf0, nf0);

    let exec_ix = try_build_exec_via_escrow(&ExecViaEscrowParams {
        program_id,
        payer,
        pool_id,
        vk_id: VK_ID_DEFAULT,
        escrow_shard: shard_id,
        change_mask: 0,
        options,
        root_ring_kind: ROOT_RING_SLOT,
        root_ring_idx: 0,
        proof_192: proved.proof_192,
        nf0: proved.nf0,
        nf1: [0u8; 32],
        cm0: [0u8; 32],
        cm1: [0u8; 32],
        exec_pre: proved.exec_pre,
        out_pre: proved.out_pre,
        rfd_pre: proved.rfd_pre,
        amount_in,
        min_amount_out,
        relayer_fee_amount: 0,
        out_stealth_owner: dyn_out.stealth_owner,
        out_blinding: *dyn_out.blinding,
        dyn_memo_head: dyn_out.dyn_memo_head,
        dyn_mask_72: *dyn_out.dyn_mask_72,
        router_program: custom_program,
        router_ix_data: custom_ix_data,
        router_accounts: prepared.router_accounts,
        hook_accounts: vec![],
        change_memos: vec![],
        out_kem_ct: None,
        mint_in: wsol_mint,
        vault_in_ata: prepared.vault_in_ata,
        escrow_in_slot,
        token_prog_in: token_prog,
        fee_in_ata: None,
        mint_out: usdc_mint,
        vault_out_ata: prepared.vault_out_ata,
        escrow_out_slot,
        token_prog_out: token_prog,
        fee_out_ata: None,
        bundle_seq: 0,
        sibling_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        nf_page_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_sibling_seq: None,
        next_memo_seq: None,
        next_nf_seq: None,
        next_kem_seq: None,
    })?;
    assert_eq!(exec_ix.data[0], TAG_EXEC_VIA_ESCROW);

    // -------------------------------------------------------------------------
    // PART 2: Inbound `#![no_std]` Program CPI Wire Encoding (`audren-cpi`)
    // -------------------------------------------------------------------------
    let bob = AudrenKeys::from_seed(&[0x72u8; 32])?;
    let bob_dyn = prepare_dynamic_note_memo(&bob.full_address(), &mut demo_rng)?;
    let bob_kem_ct = bob_dyn.kem_ct.as_ref().ok_or("missing X-Wing KEM capsule")?;

    let cpi_flags =
        DEPOSIT_FLAG_SEPARATE_RENT_PAYER | DEPOSIT_FLAG_DYNAMIC_MEMO | DEPOSIT_FLAG_KEM_CAPSULE;
    let mut wire_buf = [0u8; DEPOSIT_BASE_WIRE_LEN + XWING_CT_LEN];
    let encoded_len = encode_deposit_data(
        pool_id,
        cpi_flags,
        50_000_000,
        &bob_dyn.user_pre,
        &bob_dyn.memo_input_106,
        Some(bob_kem_ct),
        &mut wire_buf,
    )
    .ok_or("audren-cpi encode_deposit_data failed")?;
    assert_eq!(encoded_len, DEPOSIT_BASE_WIRE_LEN + XWING_CT_LEN);

    let cu = recommended_cu_limit_exec_via_escrow(250_000, 0, 0);
    println!("Vendor-neutral Custom CPI Example PASSED (Rust):");
    println!("  Outbound ExecViaEscrow (0x15) wire bytes : {}", exec_ix.data.len());
    println!("  Outbound ExecViaEscrow account metas     : {}", exec_ix.accounts.len());
    println!("  Outbound ExecViaEscrow BLS12-381 proof   : {} B", proved.proof_192.len());
    println!("  Recommended ExecViaEscrow CU limit       : {cu}");
    println!("  Inbound #![no_std] audren-cpi Deposit    : {encoded_len} B (SEPARATE_RENT_PAYER | DYNAMIC_MEMO | X-Wing KEM)");
    Ok(())
}
