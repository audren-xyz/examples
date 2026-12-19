use audren_client::AudrenWallet;
use audren_prover::{
    prove_audren_proof, verify_audren_proof, AudrenPublicInputs, AudrenSpendWitness,
    AudrenVerifyScratch, HostSha256, Kb, RedundantForestClient, SUITE_1IN_UNION,
};
use audren_prover::{derive_asset_id, sha256_slices};

fn main() {
    let alice = AudrenWallet::from_seed(sha256_slices(&[b"ex/quickstart/alice"]));
    let bob = AudrenWallet::from_seed(sha256_slices(&[b"ex/quickstart/bob"]));
    let sol_asset = derive_asset_id(&[0u8; 32]);

    let (rho, cm, view_tag, backup55) =
        alice.seal_self_backup(2_000_000_000, sol_asset, [0x11; 12]).expect("seal self backup");
    let mut forest = RedundantForestClient::new();
    let gpos = forest.append(cm);
    assert_eq!(gpos, 0);

    let in1 = forest.witness_for(alice.spend_sk(), alice.nk(), rho, 2_000_000_000, sol_asset, gpos);
    let domain_ctx = b"audren/example/quickstart".to_vec();
    let wit = AudrenSpendWitness {
        suite_id: SUITE_1IN_UNION,
        domain_ctx: domain_ctx.clone(),
        forest_roots: forest.forest_roots(),
        forest_base_pos: forest.forest_base_pos(),
        in1,
        in2: None,
        chg_owner_pk: alice.owner_pk(),
        chg_rho: [Kb(101); 8],
        chg_amount: 500_000_000,
        has_chg: true,
        bob_owner_pk: bob.owner_pk(),
        bob_rho: [Kb(202); 8],
        bob_amount: 1_500_000_000,
        has_bob: true,
        pub_total: 0,
        pub_asset: [Kb::ZERO; 2],
        rng_seed: [7u8; 32],
        target_auth_cap: None,
    };

    let (proof, pub_c) = prove_audren_proof(HostSha256, &wit).expect("prove SUITE_1IN_UNION");
    let roots = forest.forest_roots();
    let bp = forest.forest_base_pos();
    let pub_in = AudrenPublicInputs {
        suite_id: SUITE_1IN_UNION,
        domain_ctx: &domain_ctx,
        forest_roots: &roots,
        forest_base_pos: &bp,
        nf1: pub_c.nf1,
        nf2: pub_c.nf2,
        cm_chg: pub_c.cm_chg,
        has_chg: true,
        cm_bob: pub_c.cm_bob,
        has_bob: true,
        pub_total: 0,
        pub_asset: [Kb::ZERO; 2],
    };
    let mut scratch = Box::new(AudrenVerifyScratch::zeroed());
    verify_audren_proof(HostSha256, &pub_in, &proof, &mut scratch).expect("verify SUITE_1IN_UNION");

    println!(
        "[rust quickstart] OK — SUITE_1IN_UNION proof={} B (0 B setup, viewTag={:02x?}, backup={} B)",
        proof.len(),
        view_tag,
        backup55.len()
    );
}
