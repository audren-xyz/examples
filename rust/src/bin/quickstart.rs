//! Prove a private payment and check the proof.

use audren_client::{AssetRef, AudrenWallet};
use audren_prover::{
    prove_audren_proof_random, verify_audren_proof, AudrenPublicInputs, AudrenSpendWitness,
    AudrenVerifyScratch, HostSha256, Kb, RedundantForestClient, SUITE_1IN_UNION,
};

fn main() -> Result<(), &'static str> {
    let alice = AudrenWallet::from_seed([0x33; 32]);
    let bob = AudrenWallet::from_seed([0x44; 32]);
    // A token is its mint and its decimals; `AssetRef::new(mint, decimals)` names any other one.
    let sol = AssetRef::NATIVE_SOL.id();

    // Alice owns a note of 2 SOL. The 55-byte memo goes on chain with it, so that her seed alone
    // finds the note again.
    let (rho, commitment, _view_tag, memo) = alice.seal_self_backup_random(2_000_000_000, sol)?;
    let mut forest = RedundantForestClient::new();
    let position = forest.append(commitment);

    // She pays Bob 1.5 SOL and keeps 0.5 SOL. `shielded_transfer` shows how Bob gets the note.
    let (change_rho, ..) = alice.seal_self_backup_random(500_000_000, sol)?;
    let (bob_rho, ..) = bob.seal_self_backup_random(1_500_000_000, sol)?;
    // Everything public about the transaction goes in here (`ix::compute_spend_ctx`), so nobody can
    // change it afterwards.
    let domain_ctx = [7u8; 32];
    let mut witness = AudrenSpendWitness {
        suite_id: SUITE_1IN_UNION,
        domain_ctx: domain_ctx.to_vec(),
        forest_roots: forest.forest_roots(),
        forest_base_pos: forest.forest_base_pos(),
        in1: forest.witness_for(
            alice.spend_sk(),
            alice.nk(),
            rho,
            2_000_000_000,
            sol,
            position,
        ),
        in2: None,
        chg_owner_pk: alice.owner_pk(),
        chg_rho: change_rho,
        chg_amount: 500_000_000,
        has_chg: true,
        bob_owner_pk: bob.owner_pk(),
        bob_rho,
        bob_amount: 1_500_000_000,
        has_bob: true,
        pub_total: 0, // Nothing leaves the pool.
        pub_asset: [Kb::ZERO; 2],
        // `prove_audren_proof_random` fills it in. A known seed, or one used twice, would reveal
        // the payment.
        rng_seed: [0; 32],
        target_auth_cap: None,
    };
    let (proof, public) = prove_audren_proof_random(HostSha256, &mut witness)?;

    // What the program checks. It sees neither who pays whom nor how much.
    let mut public_inputs = AudrenPublicInputs {
        suite_id: SUITE_1IN_UNION,
        domain_ctx: &domain_ctx,
        forest_roots: &witness.forest_roots,
        forest_base_pos: &witness.forest_base_pos,
        nf1: public.nf1,
        nf2: public.nf2,
        cm_chg: public.cm_chg,
        has_chg: true,
        cm_bob: public.cm_bob,
        has_bob: true,
        pub_total: 0,
        pub_asset: [Kb::ZERO; 2],
    };
    let mut scratch = Box::new(AudrenVerifyScratch::zeroed());
    assert!(verify_audren_proof(HostSha256, &public_inputs, &proof, &mut scratch).is_ok());
    let other_transaction = [8u8; 32];
    public_inputs.domain_ctx = &other_transaction;
    assert!(verify_audren_proof(HostSha256, &public_inputs, &proof, &mut scratch).is_err());

    println!(
        "[quickstart] OK: proof {} B, recovery memo {} B",
        proof.len(),
        memo.len()
    );
    Ok(())
}
