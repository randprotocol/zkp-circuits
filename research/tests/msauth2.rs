//! fullnode #215: the `msauth2` guest — `msauth` with a scheme id per signer (Dilithium2,
//! ML-DSA-44, ML-DSA-65), against the host model `msauth::v2`. Execution only (no proofs); the
//! tier gate builds traces, it does not prove.
use rand_zkvm::emulator::{execute, Syscall};
use rand_zkvm::guests::compiled;
use rand_zkvm::machine::Tier;
use rand_zkvm::msauth::v2::{self, msauth2_inputs, Scheme, Slot, CONTEXT, M_MAX, MSAUTH2_TIER, SLOT_WORDS};
use rand_zkvm::msauth::{auth_commit, msauth_inputs, nk, policy, signing_message, AUTH, MS_LEAF, MS_LEAF2, MS_NODE, MS_POLICY, NK_MS};
use rand_zkvm::notes::{hash, Word8};

const BINDING: [u32; 8] = [11, 22, 33, 44, 55, 66, 77, 88];
const MSK: Word8 = [5; 8];
const SALT: Word8 = [6; 8];
const REFUSED: u32 = 0xdead_beef;

/// A signer: its scheme, public key, and a signing function.
struct Signer {
    scheme: Scheme,
    pk: Vec<u8>,
    sign: Box<dyn Fn(&[u8], Option<&[u8]>) -> Vec<u8>>,
}

fn signer(scheme: Scheme, i: u8) -> Signer {
    let mut seed = [i + 1; 32];
    seed[31] = scheme.id() as u8;
    use crystals_dilithium::RandomMode::Deterministic;
    match scheme {
        Scheme::Dilithium2 => {
            let kp = crystals_dilithium::dilithium2::Keypair::generate(Some(&seed)).unwrap();
            Signer { scheme, pk: kp.public.to_bytes().to_vec(), sign: Box::new(move |m, _| kp.sign(m).to_vec()) }
        }
        Scheme::MlDsa44 => {
            let kp = crystals_dilithium::ml_dsa_44::Keypair::generate(Some(&seed)).unwrap();
            Signer { scheme, pk: kp.public.to_bytes().to_vec(), sign: Box::new(move |m, c| kp.sign(m, c, Deterministic).unwrap().to_vec()) }
        }
        Scheme::MlDsa65 => {
            let kp = crystals_dilithium::ml_dsa_65::Keypair::generate(Some(&seed)).unwrap();
            Signer { scheme, pk: kp.public.to_bytes().to_vec(), sign: Box::new(move |m, c| kp.sign(m, c, Deterministic).unwrap().to_vec()) }
        }
    }
}

struct Fixture {
    signers: Vec<Signer>,
    root: Word8,
    paths: Vec<[Word8; 4]>,
}

fn fixture(schemes: &[Scheme]) -> Fixture {
    let signers: Vec<Signer> = schemes.iter().enumerate().map(|(i, s)| signer(*s, i as u8)).collect();
    let (root, paths) = v2::signer_tree(&signers.iter().map(|s| (s.scheme, s.pk.clone())).collect::<Vec<_>>());
    Fixture { signers, root, paths }
}

/// Slot `i`, signed over `binding` the scheme's way (FIPS 204 under `CONTEXT`).
fn slot(f: &Fixture, i: usize, binding: &[u32; 8]) -> Slot {
    let s = &f.signers[i];
    let ctx = if s.scheme == Scheme::Dilithium2 { None } else { Some(&CONTEXT[..]) };
    Slot { index: i as u32, scheme: s.scheme, pk: s.pk.clone(), sig: (s.sign)(&signing_message(binding), ctx), path: f.paths[i] }
}

fn exec(input: &[u32]) -> rand_zkvm::emulator::Execution {
    let e = execute(&compiled::msauth2(), input, &BINDING, Tier(22).max_cycles()).unwrap();
    assert!(e.halted);
    e
}
fn run(input: &[u32]) -> [u32; 8] {
    exec(input).outputs[..8].try_into().unwrap()
}
fn expected(f: &Fixture, t: u32) -> Word8 {
    auth_commit(&nk(&MSK, &policy(t, &f.root)), &SALT)
}
fn refused(input: &[u32]) -> bool {
    run(input)[7] == REFUSED
}

use Scheme::{Dilithium2 as D2, MlDsa44 as M44, MlDsa65 as M65};

#[test]
fn leaves_carry_the_scheme_id_and_dilithium2_leaves_are_unchanged() {
    let pk = vec![7u8; 1312];
    assert_eq!(v2::leaf(D2, &pk), rand_zkvm::msauth::leaf(&[7u8; 1312]));
    let mut m = vec![2u32];
    m.extend(std::iter::repeat_n(0x0707_0707, 328));
    assert_eq!(v2::leaf(M44, &pk), hash(MS_LEAF2, &m));
    assert_ne!(v2::leaf(M44, &pk), v2::leaf(D2, &pk));
    let pk65 = vec![7u8; 1952];
    let mut m = vec![3u32];
    m.extend(std::iter::repeat_n(0x0707_0707, 488));
    assert_eq!(v2::leaf(M65, &pk65), hash(MS_LEAF2, &m));
}

#[test]
fn the_tagged_leaf_domain_is_its_own() {
    let tags = [AUTH, MS_LEAF, MS_NODE, MS_POLICY, NK_MS, MS_LEAF2];
    let mut s = tags.to_vec();
    s.sort();
    s.dedup();
    assert_eq!(s.len(), tags.len());
    assert!(MS_LEAF2 >= 64 && MS_LEAF2 != 0xff);
}

/// The sponge state after absorbing the full 4-word blocks of `msg` (rate 4, overwrite, no
/// padding: `hash::sponge_hash`'s absorption), before the last partial block.
fn state_after_full_blocks(msg: &[u32]) -> [rand_zkvm::machine::Val; 8] {
    use p3_field::PrimeCharacteristicRing;
    let mut st = [rand_zkvm::machine::Val::ZERO; 8];
    for c in msg.chunks_exact(4) {
        for (k, w) in c.iter().enumerate() {
            st[k] = rand_zkvm::machine::Val::from_u32(*w);
        }
        st = rand_zkvm::hash::permute_state(st);
    }
    st
}

/// Review fix (Task 5, round 1): a Dilithium2 key and an ML-DSA-44 key are both 328 words, and
/// the sponge neither pads nor binds the length. Under one domain word, the tagged preimage
/// `[MS_LEAF, 2, q0..q327]` is the untagged `[MS_LEAF, pk0..pk327]` with `pk = [2, q0..q326]`
/// plus one word: the 82 full blocks are equal, so the two leaves collide as soon as `q327`
/// equals the state's lane 1 — no permutation collision needed. With `MS_LEAF2` the first block,
/// and so every state after it, differs.
#[test]
fn a_shifted_dilithium2_key_shares_no_sponge_state_with_an_ml_dsa_44_key() {
    let q: Vec<u32> = (0..328u32).map(|i| i.wrapping_mul(0x9e37_79b9) ^ 0x5a5a).collect();
    let mut d2 = vec![2u32];
    d2.extend_from_slice(&q[..327]);
    let untagged: Vec<u32> = [MS_LEAF].iter().chain(&d2).copied().collect();
    let tagged_old: Vec<u32> = [MS_LEAF, 2].iter().chain(&q).copied().collect();
    let tagged_new: Vec<u32> = [MS_LEAF2, 2].iter().chain(&q).copied().collect();
    assert_eq!((untagged.len(), tagged_old.len()), (329, 330));
    // The flaw being fixed: under MS_LEAF the 82 full blocks coincide.
    assert_eq!(state_after_full_blocks(&untagged), state_after_full_blocks(&tagged_old));
    // The fix: under MS_LEAF2 they do not, and the leaves differ.
    assert_ne!(state_after_full_blocks(&untagged), state_after_full_blocks(&tagged_new));
    let bytes = |w: &[u32]| w.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<u8>>();
    assert_eq!(v2::leaf(D2, &bytes(&d2)), hash(MS_LEAF, &d2));
    assert_eq!(v2::leaf(M44, &bytes(&q)), hash(MS_LEAF2, &tagged_new[1..]));
    assert_ne!(v2::leaf(D2, &bytes(&d2)), v2::leaf(M44, &bytes(&q)));
}

#[test]
fn the_witness_has_its_fixed_length_and_pinned_offsets() {
    let f = fixture(&[M65, D2]);
    let w = msauth2_inputs(&[3; 8], &[4; 8], 2, &[slot(&f, 0, &BINDING), slot(&f, 1, &BINDING)]);
    assert_eq!(w.len(), v2::MSAUTH2_WORDS);
    assert_eq!((w[16], w[17], w[18], w[19]), (2, 1, 0, 3));
    let b1 = 17 + SLOT_WORDS;
    assert_eq!((w[b1], w[b1 + 1], w[b1 + 2]), (1, 1, 1));
    // Dilithium2's 328-word pk and 605-word sig, zero-padded to the 488 / 828-word fields.
    assert!(w[b1 + 3 + 328..b1 + 3 + 488].iter().all(|&x| x == 0));
    assert!(w[b1 + 491 + 605..b1 + 491 + 828].iter().all(|&x| x == 0));
    assert_eq!(&w[b1 + 1319..b1 + 1327], &f.paths[1][0]);
    assert!(w[17 + 2 * SLOT_WORDS..].iter().all(|&x| x == 0));
}

#[test]
fn two_of_three_ml_dsa_65_publishes_the_hosts_commit() {
    let f = fixture(&[M65, M65, M65]);
    let input = msauth2_inputs(&MSK, &SALT, 2, &[slot(&f, 0, &BINDING), slot(&f, 2, &BINDING)]);
    assert_eq!(run(&input), expected(&f, 2));
}

#[test]
fn a_mixed_account_publishes_the_hosts_commit() {
    let f = fixture(&[D2, M44, M65]);
    let all: Vec<Slot> = (0..3).map(|i| slot(&f, i, &BINDING)).collect();
    assert_eq!(run(&msauth2_inputs(&MSK, &SALT, 3, &all)), expected(&f, 3));
    for pair in [[0, 1], [0, 2], [1, 2]] {
        let s: Vec<Slot> = pair.iter().map(|&i| all[i].clone()).collect();
        assert_eq!(run(&msauth2_inputs(&MSK, &SALT, 2, &s)), expected(&f, 2), "{pair:?}");
    }
}

/// A Dilithium2-only account: same root, and the same commit under `msauth` and `msauth2`.
#[test]
fn a_dilithium2_account_has_the_same_commit_under_both_guests() {
    let f = fixture(&[D2, D2, D2]);
    let pks: Vec<[u8; 1312]> = f.signers.iter().map(|s| s.pk.clone().try_into().unwrap()).collect();
    assert_eq!(rand_zkvm::msauth::signer_tree(&pks).0, f.root);
    let slots: Vec<Slot> = [0, 2].iter().map(|&i| slot(&f, i, &BINDING)).collect();
    let v1: Vec<rand_zkvm::msauth::Slot> = slots
        .iter()
        .map(|s| rand_zkvm::msauth::Slot { index: s.index, pk: s.pk.clone().try_into().unwrap(), sig: s.sig.clone().try_into().unwrap(), path: s.path })
        .collect();
    let old = execute(&compiled::msauth(), &msauth_inputs(&MSK, &SALT, 2, &v1), &BINDING, Tier(22).max_cycles()).unwrap();
    let new = run(&msauth2_inputs(&MSK, &SALT, 2, &slots));
    assert_eq!(new, expected(&f, 2));
    assert_eq!(old.outputs[..8], new[..]);
}

#[test]
fn a_wrong_or_unknown_scheme_word_is_refused() {
    let f = fixture(&[M44, M65, D2]);
    for (i, bad) in [(0usize, 1u32), (0, 3), (1, 2), (1, 1), (2, 2), (2, 0), (2, 4), (2, 0x20)] {
        let mut input = msauth2_inputs(&MSK, &SALT, 1, &[slot(&f, i, &BINDING)]);
        input[19] = bad;
        assert!(refused(&input), "signer {i} as scheme {bad}");
    }
}

/// The FIPS 204 signers sign under `randprotocol`: no context, or another one, is refused, as is
/// a signature over another binding.
#[test]
fn ml_dsa_signatures_must_carry_the_context_and_the_binding() {
    let f = fixture(&[M44, M65]);
    for i in 0..2 {
        let s = &f.signers[i];
        for ctx in [None, Some(&b"randprotocoL"[..])] {
            let mut sl = slot(&f, i, &BINDING);
            sl.sig = (s.sign)(&signing_message(&BINDING), ctx);
            assert!(refused(&msauth2_inputs(&MSK, &SALT, 1, &[sl])), "{:?} ctx {ctx:?}", s.scheme);
        }
        let mut other = BINDING;
        other[0] ^= 1;
        let sl = slot(&f, i, &other);
        assert!(refused(&msauth2_inputs(&MSK, &SALT, 1, &[sl])));
    }
}

#[test]
fn one_bad_signature_among_enough_good_ones_is_refused() {
    let f = fixture(&[M65, M65, M44]);
    let mut s: Vec<Slot> = (0..3).map(|i| slot(&f, i, &BINDING)).collect();
    s[1].sig[200] ^= 1;
    assert!(refused(&msauth2_inputs(&MSK, &SALT, 2, &s)));
}

#[test]
fn the_msauth_checks_still_hold() {
    let f = fixture(&[M65, M44, D2]);
    let a = slot(&f, 0, &BINDING);
    let b = slot(&f, 1, &BINDING);
    // below threshold
    assert!(refused(&msauth2_inputs(&MSK, &SALT, 3, &[a.clone(), b.clone()])));
    // duplicate / descending indices
    assert!(refused(&msauth2_inputs(&MSK, &SALT, 2, &[a.clone(), a.clone()])));
    assert!(refused(&msauth2_inputs(&MSK, &SALT, 2, &[b.clone(), a.clone()])));
    // threshold 0 and over M_MAX
    assert!(refused(&msauth2_inputs(&MSK, &SALT, 0, &[a.clone()])));
    assert!(refused(&msauth2_inputs(&MSK, &SALT, 4, &[a.clone()])));
    // a non-boolean active word
    let mut w = msauth2_inputs(&MSK, &SALT, 1, &[a.clone()]);
    w[17] = 2;
    assert!(refused(&w));
    // slots from two policies
    let g = fixture(&[M65, M44]);
    assert!(refused(&msauth2_inputs(&MSK, &SALT, 2, &[a.clone(), slot(&g, 1, &BINDING)])));
    // a corrupted sibling
    let mut c = b.clone();
    c.path[2][3] ^= 1;
    assert!(refused(&msauth2_inputs(&MSK, &SALT, 2, &[a.clone(), c])));
    // inactive slots are ignored even with garbage
    let mut w = msauth2_inputs(&MSK, &SALT, 1, &[a.clone()]);
    for s in 1..M_MAX {
        let base = 17 + SLOT_WORDS * s;
        assert_eq!(w[base], 0);
        for x in &mut w[base + 1..base + SLOT_WORDS] {
            *x = 0x1234_5678;
        }
    }
    assert_eq!(run(&w), expected(&f, 1));
}

/// A key registered under one scheme cannot be presented under another: an ML-DSA-44 key (the same
/// sizes as Dilithium2) presented as scheme 1 hashes to the untagged leaf, which is not in the tree.
#[test]
fn a_member_key_presented_under_another_scheme_does_not_open_to_the_root() {
    let f = fixture(&[M44, D2]);
    let mut s = slot(&f, 0, &BINDING);
    s.scheme = D2;
    s.sig = (f.signers[0].sign)(&signing_message(&BINDING), None);
    assert!(refused(&msauth2_inputs(&MSK, &SALT, 1, &[s])));
}

/// The guest against the host model over random mixed policies.
#[test]
fn the_guest_matches_the_host_model_on_random_policies() {
    let mut x = 0x2545_f491_4f6c_dd1du64;
    let mut next = move |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n
    };
    for _ in 0..4 {
        let n = 1 + next(5) as usize;
        let schemes: Vec<Scheme> = (0..n).map(|_| [D2, M44, M65][next(3) as usize]).collect();
        let f = fixture(&schemes);
        let k = 1 + next(n.min(M_MAX) as u64) as usize;
        let mut idx: Vec<usize> = (0..n).collect();
        while idx.len() > k {
            idx.remove(next(idx.len() as u64) as usize);
        }
        let t = 1 + next(k as u64) as u32;
        let slots: Vec<Slot> = idx.iter().map(|&i| slot(&f, i, &BINDING)).collect();
        assert_eq!(run(&msauth2_inputs(&MSK, &SALT, t, &slots)), expected(&f, t), "{schemes:?} {idx:?} t={t}");
    }
}

// ---- cycles, MODQ calls and the tier ----------------------------------------------------------

fn workload(p: &rand_zkvm::isa::Program, input: &[u32], e: &rand_zkvm::emulator::Execution) -> (usize, usize) {
    let cycles = e.cycles() + p.digest_rows() + rand_zkvm::hash::input_digest_row_count(input.len()) + rand_zkvm::hash::public_digest_row_count(BINDING.len());
    (cycles, rand_zkvm::msauth::poseidon2_permutations(p, input.len(), e))
}

/// Per-scheme cost of one signer slot (`--nocapture` prints the table in the report), and the
/// tier at `M_MAX` signers of each scheme.
#[test]
fn cycles_and_modq_calls_per_scheme() {
    let p = compiled::msauth2();
    eprintln!("msauth2: {} program words", p.words.len());
    for scheme in [D2, M44, M65] {
        let f = fixture(&[scheme; M_MAX]);
        let mut prev = 0usize;
        for k in 1..=M_MAX {
            let slots: Vec<Slot> = (0..k).map(|i| slot(&f, i, &BINDING)).collect();
            let input = msauth2_inputs(&MSK, &SALT, 1, &slots);
            let e = exec(&input);
            assert_eq!(e.outputs[..8], expected(&f, 1));
            let keccak = e.events.iter().filter(|ev| matches!(ev.sys, Some(Syscall::Keccak { .. }))).count();
            let modq = e.events.iter().filter(|ev| matches!(ev.sys, Some(Syscall::Modq { .. }))).count();
            let (cycles, perms) = workload(&p, &input, &e);
            assert_eq!(modq, k * if scheme == M65 { 28 } else { 18 });
            eprintln!(
                "MSAUTH2 {scheme:?} M = {k}: {} cycles (+{} for this slot), {keccak} keccak, {modq} modq, {perms} poseidon2 perms; workload {cycles} -> {:?}",
                e.cycles(),
                e.cycles() - prev,
                Tier::for_workload(cycles, perms)
            );
            prev = e.cycles();
        }
    }
}

/// The tier gate: `M_MAX` ML-DSA-65 signers (the most expensive slot) need `MSAUTH2_TIER` = 20
/// (tiers are even; 18 holds 2^18 cycles), counting cycles and Poseidon2 permutations, while two
/// of them still fit tier 18; traces are built at tier 20 (no proof) and their declared heights
/// printed.
#[test]
fn m_max_ml_dsa_65_needs_tier_20_and_two_fit_tier_18() {
    let p = compiled::msauth2();
    let f = fixture(&[M65; M_MAX]);
    let slots: Vec<Slot> = (0..M_MAX).map(|i| slot(&f, i, &BINDING)).collect();
    let two = msauth2_inputs(&MSK, &SALT, 1, &slots[..2]);
    let e2 = exec(&two);
    let (c2, p2) = workload(&p, &two, &e2);
    assert_eq!(Tier::for_workload(c2, p2), Some(Tier(18)), "two ML-DSA-65 signers: {c2} cycles");
    let input = msauth2_inputs(&MSK, &SALT, 1, &slots);
    let e = exec(&input);
    let (cycles, perms) = workload(&p, &input, &e);
    assert_eq!(Tier::for_workload(cycles, perms), Some(MSAUTH2_TIER), "{cycles} cycles, {perms} perms");
    let t = rand_zkvm::machine::build_traces_salted_with(&p, &input, &BINDING, [0; 4], &e, MSAUTH2_TIER, Default::default()).unwrap();
    eprintln!(
        "MSAUTH2 GATE: M = {M_MAX} x ML-DSA-65: {cycles} cycles, {perms} perms -> {MSAUTH2_TIER:?}; log heights program {} input {} keccak {} modq {} mem {} poseidon2 {} public {}",
        t.program_log_height, t.input_log_height, t.keccak_log_height, t.modq_log_height, t.mem_log_height, t.poseidon2_log_height, t.public_log_height
    );
}
