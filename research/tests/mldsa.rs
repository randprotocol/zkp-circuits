//! fullnode #215: `dilithium-core`'s parameter-generic verifier (`mldsa::verify_words_p`) for FIPS
//! 204 ML-DSA-44 / ML-DSA-65 against `crystals-dilithium` 2.0.0's own `ml_dsa_44` / `ml_dsa_65`
//! (pure mode, context `randprotocol`), and for round-3 Dilithium2 against the existing
//! `verify_words_with` (the regression: the generic path is the same verifier). Host-only, plus
//! two guest runs (`mldsa65-verify`) that record cycles and `MODQ` calls.
use dilithium_core::mldsa::{self, CONTEXT};
use dilithium_core::ring::{Arena, SoftRing};
use dilithium_core::{Dilithium2, MlDsa44, MlDsa65, Params};
use rand_zkvm::dilithium_host::{HostKeccak, HostModq};

fn words(b: &[u8]) -> Vec<u32> {
    let mut v = vec![0u32; b.len().div_ceil(4)];
    for (i, x) in b.iter().enumerate() {
        v[i / 4] |= (*x as u32) << (8 * (i % 4));
    }
    v
}

/// Our verdict, over both ring backends and both entry points (bytes, words); they must agree.
fn ours<P: Params>(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let soft = mldsa::verify_p::<P, _, _>(&mut HostKeccak, &mut SoftRing, &mut Box::new(Arena::new()), pk, ctx, msg, sig);
    let chip = mldsa::verify_p::<P, _, _>(&mut HostKeccak, &mut HostModq, &mut Box::new(Arena::new()), pk, ctx, msg, sig);
    assert_eq!(soft, chip, "SoftRing and HostModq disagree");
    if pk.len() == P::PK_BYTES && sig.len() == P::SIG_BYTES {
        let w = mldsa::verify_words_p::<P, _, _>(&mut HostKeccak, &mut HostModq, &mut Box::new(Arena::new()), &words(pk), ctx, msg, &words(sig));
        assert_eq!(w, chip, "word path");
    }
    chip
}

/// The deterministic 32-byte keygen seed of case `seed`.
fn seed32(seed: u64, tag: u8) -> [u8; 32] {
    let mut s = [tag; 32];
    s[..8].copy_from_slice(&seed.to_le_bytes());
    s
}

fn msg_of(seed: u64, len: usize) -> Vec<u8> {
    (0..len).map(|i| (i as u64 * 31 + seed) as u8).collect()
}

macro_rules! scheme_tests {
    ($modname:ident, $crate_mod:ident, $P:ty, $pk:expr, $sig:expr) => {
        mod $modname {
            use super::*;
            use crystals_dilithium::$crate_mod::{Keypair, PublicKey};
            use crystals_dilithium::RandomMode;

            fn case(seed: u64, len: usize) -> (Keypair, Vec<u8>) {
                (Keypair::generate(Some(&seed32(seed, 0x5a))).unwrap(), msg_of(seed, len))
            }
            fn theirs(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
                PublicKey::from_bytes(pk).unwrap().verify(msg, sig, Some(ctx))
            }

            #[test]
            fn sizes_match_the_crate() {
                assert_eq!(<$P>::PK_BYTES, crystals_dilithium::$crate_mod::PUBLICKEYBYTES);
                assert_eq!(<$P>::SIG_BYTES, crystals_dilithium::$crate_mod::SIGNBYTES);
                assert_eq!((<$P>::PK_BYTES, <$P>::SIG_BYTES), ($pk, $sig));
            }

            /// The KATs: deterministic and hedged signatures by the crate, under the chain's
            /// context, verify here; message lengths cover 0, the rate edges and the msauth 45.
            #[test]
            fn crate_signatures_under_the_randprotocol_context_verify() {
                for seed in 0..60u64 {
                    let len = [0usize, 1, 45, 63, 64, 135, 136, 137, 300][seed as usize % 9];
                    let (kp, msg) = case(seed, len);
                    let mode = if seed % 2 == 0 { RandomMode::Deterministic } else { RandomMode::Hedged };
                    let sig = kp.sign(&msg, Some(CONTEXT), mode).unwrap();
                    let pk = kp.public.to_bytes();
                    assert!(theirs(&pk, CONTEXT, &msg, &sig));
                    assert!(ours::<$P>(&pk, CONTEXT, &msg, &sig), "seed {seed}");
                }
            }

            #[test]
            fn the_context_is_bound() {
                let (kp, msg) = case(7, 45);
                let pk = kp.public.to_bytes();
                let sig = kp.sign(&msg, Some(CONTEXT), RandomMode::Deterministic).unwrap();
                for ctx in [&b""[..], b"randprotocoL", b"randprotocol\0", b"rand"] {
                    assert_eq!(ours::<$P>(&pk, ctx, &msg, &sig), theirs(&pk, ctx, &msg, &sig));
                    assert!(!ours::<$P>(&pk, ctx, &msg, &sig), "{ctx:?}");
                }
                // An empty-context signature verifies under the empty context only.
                let sig0 = kp.sign(&msg, None, RandomMode::Deterministic).unwrap();
                assert!(ours::<$P>(&pk, b"", &msg, &sig0));
                assert!(!ours::<$P>(&pk, CONTEXT, &msg, &sig0));
                // A 255-byte context is legal, 256 is not.
                let long = [7u8; 255];
                let sigl = kp.sign(&msg, Some(&long), RandomMode::Deterministic).unwrap();
                assert!(ours::<$P>(&pk, &long, &msg, &sigl));
                assert!(!ours::<$P>(&pk, &[7u8; 256], &msg, &sigl));
            }

            #[test]
            fn tampering_with_any_part_agrees_with_the_crate() {
                let (kp, msg) = case(1, 45);
                let sig = kp.sign(&msg, Some(CONTEXT), RandomMode::Deterministic).unwrap();
                let pk = kp.public.to_bytes();
                for i in (0..sig.len()).step_by(13) {
                    let mut s = sig.to_vec();
                    s[i] ^= 1 << (i % 8);
                    assert_eq!(ours::<$P>(&pk, CONTEXT, &msg, &s), theirs(&pk, CONTEXT, &msg, &s), "sig byte {i}");
                }
                for i in (0..pk.len()).step_by(97) {
                    let mut p = pk.to_vec();
                    p[i] ^= 1;
                    assert!(!ours::<$P>(&p, CONTEXT, &msg, &sig), "pk byte {i}");
                }
                let mut m = msg.clone();
                m[44] ^= 0x80;
                assert!(!ours::<$P>(&pk, CONTEXT, &m, &sig));
                assert!(!ours::<$P>(&pk, CONTEXT, &msg[..44], &sig));
            }

            /// The hint section: every count byte and index byte, through a spread of values,
            /// agrees with the crate (malformed sections: counts decreasing or over omega, indices
            /// not increasing, nonzero tail).
            #[test]
            fn hint_section_mutations_agree_with_the_crate() {
                let (kp, msg) = case(3, 45);
                let sig = kp.sign(&msg, Some(CONTEXT), RandomMode::Deterministic).unwrap();
                let pk = kp.public.to_bytes();
                let off = <$P>::CTILDE_BYTES + <$P>::L * <$P>::POLYZ_PACKEDBYTES;
                let mut rejected = 0;
                for j in 0..<$P>::OMEGA + <$P>::K {
                    for v in [0u8, 1, 2, sig[off + j].wrapping_add(1), sig[off + j].wrapping_sub(1), <$P>::OMEGA as u8, <$P>::OMEGA as u8 + 1, 255] {
                        let mut s = sig.to_vec();
                        s[off + j] = v;
                        let t = theirs(&pk, CONTEXT, &msg, &s);
                        assert_eq!(ours::<$P>(&pk, CONTEXT, &msg, &s), t, "hint byte {j} = {v}");
                        rejected += !t as usize;
                    }
                }
                assert!(rejected > 0);
            }

            /// `z` at the norm bound: a coefficient of `gamma1 - beta` (rejected) and
            /// `gamma1 - beta - 1` (in range), positive and negative, at several positions.
            #[test]
            fn z_bound_agrees_with_the_crate() {
                let (kp, msg) = case(4, 45);
                let sig = kp.sign(&msg, Some(CONTEXT), RandomMode::Deterministic).unwrap();
                let pk = kp.public.to_bytes();
                let bits = if <$P>::GAMMA1 == 1 << 17 { 18 } else { 20 };
                let g1 = <$P>::GAMMA1 as i64;
                let b = (<$P>::GAMMA1 - <$P>::BETA) as i64;
                for (poly, coef) in [(0usize, 0usize), (0, 1), (0, 255), (1, 7), (<$P>::L - 1, 128), (<$P>::L - 1, 255)] {
                    for zval in [b, b - 1, -b, -(b - 1), 0] {
                        let t = (g1 - zval) as u64; // the packed field is gamma1 - z
                        let mut s = sig.to_vec();
                        let base = 8 * (<$P>::CTILDE_BYTES + poly * <$P>::POLYZ_PACKEDBYTES) + bits * coef;
                        for k in 0..bits {
                            let bit = base + k;
                            s[bit / 8] = s[bit / 8] & !(1 << (bit % 8)) | (((t >> k) & 1) as u8) << (bit % 8);
                        }
                        let th = theirs(&pk, CONTEXT, &msg, &s);
                        assert_eq!(ours::<$P>(&pk, CONTEXT, &msg, &s), th, "poly {poly} coef {coef} z {zval}");
                        if zval.abs() >= b {
                            assert!(!th);
                        }
                    }
                }
            }

            #[test]
            fn random_garbage_agrees_and_never_panics() {
                let mut x = 0x9e37_79b9_7f4a_7c15u64;
                let mut next = move || {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x
                };
                let (kp, msg) = case(5, 45);
                let pk = kp.public.to_bytes();
                for _ in 0..40 {
                    let s: Vec<u8> = (0..<$P>::SIG_BYTES).map(|_| next() as u8).collect();
                    assert_eq!(ours::<$P>(&pk, CONTEXT, &msg, &s), theirs(&pk, CONTEXT, &msg, &s));
                    let p: Vec<u8> = (0..<$P>::PK_BYTES).map(|_| next() as u8).collect();
                    let sig = kp.sign(&msg, Some(CONTEXT), RandomMode::Hedged).unwrap();
                    assert_eq!(ours::<$P>(&p, CONTEXT, &msg, &sig), theirs(&p, CONTEXT, &msg, &sig));
                }
                // Wrong lengths are refused, not panicked on.
                let sig = kp.sign(&msg, Some(CONTEXT), RandomMode::Deterministic).unwrap();
                assert!(!ours::<$P>(&pk[1..], CONTEXT, &msg, &sig));
                assert!(!ours::<$P>(&pk, CONTEXT, &msg, &sig[1..]));
            }

            #[test]
            fn a_signature_for_one_key_fails_under_every_other_key() {
                let keys: Vec<Keypair> = (0..4).map(|s| case(100 + s, 0).0).collect();
                let msg = msg_of(9, 45);
                for (i, a) in keys.iter().enumerate() {
                    let sig = a.sign(&msg, Some(CONTEXT), RandomMode::Deterministic).unwrap();
                    for (j, b) in keys.iter().enumerate() {
                        assert_eq!(ours::<$P>(&b.public.to_bytes(), CONTEXT, &msg, &sig), i == j);
                    }
                }
            }
        }
    };
}

scheme_tests!(ml_dsa_44, ml_dsa_44, MlDsa44, 1312, 2420);
scheme_tests!(ml_dsa_65, ml_dsa_65, MlDsa65, 1952, 3309);

/// ML-DSA-65's three padding bytes (3 309 bytes in 828 words) must be zero in the word view.
#[test]
fn ml_dsa_65_word_padding_must_be_zero() {
    use crystals_dilithium::ml_dsa_65::Keypair;
    let kp = Keypair::generate(Some(&seed32(1, 1))).unwrap();
    let msg = msg_of(1, 45);
    let sig = kp.sign(&msg, Some(CONTEXT), crystals_dilithium::RandomMode::Deterministic).unwrap();
    let (pkw, mut sw) = (words(&kp.public.to_bytes()), words(&sig));
    assert_eq!(sw.len(), 828);
    let v = |sw: &[u32]| mldsa::verify_words_p::<MlDsa65, _, _>(&mut HostKeccak, &mut HostModq, &mut Box::new(Arena::new()), &pkw, CONTEXT, &msg, sw);
    assert!(v(&sw));
    for b in 1..4 {
        let saved = sw[827];
        sw[827] |= 1 << (8 * b);
        assert!(!v(&sw), "padding byte {b}");
        sw[827] = saved;
    }
}

/// Signatures never cross schemes: ML-DSA-44 and Dilithium2 share both sizes, so this is the case
/// the scheme id exists for.
#[test]
fn ml_dsa_44_and_dilithium2_signatures_do_not_cross() {
    let seed = seed32(2, 2);
    let k44 = crystals_dilithium::ml_dsa_44::Keypair::generate(Some(&seed)).unwrap();
    let k2 = crystals_dilithium::dilithium2::Keypair::generate(Some(&seed)).unwrap();
    let msg = msg_of(2, 45);
    let s44 = k44.sign(&msg, None, crystals_dilithium::RandomMode::Deterministic).unwrap();
    let s2 = k2.sign(&msg);
    assert!(ours::<MlDsa44>(&k44.public.to_bytes(), b"", &msg, &s44));
    assert!(!ours::<Dilithium2>(&k44.public.to_bytes(), b"", &msg, &s44));
    assert!(ours::<Dilithium2>(&k2.public.to_bytes(), b"", &msg, &s2));
    assert!(!ours::<MlDsa44>(&k2.public.to_bytes(), b"", &msg, &s2));
}

/// The Dilithium2 regression: `verify_words_p::<Dilithium2>` is `verify_words_with` (the code
/// the committed Dilithium2 guests run) on honest, tampered and context-carrying inputs.
#[test]
fn generic_dilithium2_is_the_existing_verifier() {
    use crystals_dilithium::dilithium2::Keypair;
    let existing = |pk: &[u8], msg: &[u8], sig: &[u8]| {
        let (pw, sw) = (words(pk), words(sig));
        dilithium_core::verify_words_with(
            &mut HostKeccak,
            &mut HostModq,
            &mut Box::new(Arena::new()),
            pw.as_slice().try_into().unwrap(),
            msg,
            sw.as_slice().try_into().unwrap(),
        )
    };
    let mut accepted = 0;
    for seed in 0..40u64 {
        let kp = Keypair::generate(Some(&seed32(seed, 3))).unwrap();
        let msg = msg_of(seed, (seed as usize * 7) % 200);
        let sig = kp.sign(&msg);
        let pk = kp.public.to_bytes();
        let mut s = sig.to_vec();
        if seed % 3 == 1 {
            let at = (seed as usize * 61) % s.len();
            s[at] ^= 4;
        }
        let want = existing(&pk, &msg, &s);
        assert_eq!(ours::<Dilithium2>(&pk, b"", &msg, &s), want, "seed {seed}");
        accepted += want as usize;
        // Round 3 has no context: a non-empty one is refused.
        assert!(!ours::<Dilithium2>(&pk, CONTEXT, &msg, &sig));
    }
    assert!(accepted >= 26);
}

/// `use_hint_32` (gamma2 = (q - 1) / 32) against FIPS 204's `Decompose` / `UseHint`
/// (Algorithms 36, 40) written from the standard, over every canonical residue and both hints.
#[test]
fn use_hint_32_is_fips_204_over_every_residue() {
    const Q: i64 = 8_380_417;
    const A2: i64 = (Q - 1) / 16; // 2 gamma2
    const M: i64 = (Q - 1) / A2; // 16
    let mut r = 0i64;
    while r < Q {
        // r0 = r mod± 2gamma2 (in (-gamma2, gamma2]).
        let mut r0 = r % A2;
        if r0 > A2 / 2 {
            r0 -= A2;
        }
        let (r1, r0) = if r - r0 == Q - 1 { (0, r0 - 1) } else { ((r - r0) / A2, r0) };
        let want1 = if r0 > 0 { (r1 + 1).rem_euclid(M) } else { (r1 - 1).rem_euclid(M) };
        assert_eq!(mldsa::use_hint_32(r as i32, 0) as i64, r1, "r = {r}");
        assert_eq!(mldsa::use_hint_32(r as i32, 1) as i64, want1, "r = {r}");
        r += 1;
    }
}

// ------------------------------------------------------------------------------------- guest

/// `mldsa65-verify`'s input: pk words, sig words, message byte length, message words.
fn guest_input(pk: &[u8], sig: &[u8], msg: &[u8]) -> Vec<u32> {
    let mut v = words(pk);
    v.extend(words(sig));
    v.push(msg.len() as u32);
    v.extend(words(msg));
    v
}

#[test]
fn the_mldsa65_guest_verifies_like_the_host_and_reports_its_cycles() {
    use crystals_dilithium::ml_dsa_65::Keypair;
    use rand_zkvm::emulator::Syscall;
    use rand_zkvm::machine::Tier;
    let p = rand_zkvm::guests::compiled::mldsa65_verify();
    eprintln!("mldsa65-verify: {} program words", p.words.len());
    for (seed, flip) in [(0u64, false), (1, true), (2, false), (3, false)] {
        let kp = Keypair::generate(Some(&seed32(seed, 6))).unwrap();
        let msg = msg_of(seed, 45);
        let mut sig = kp.sign(&msg, Some(CONTEXT), crystals_dilithium::RandomMode::Hedged).unwrap();
        if flip {
            sig[100] ^= 1;
        }
        let pk = kp.public.to_bytes();
        let input = guest_input(&pk, &sig, &msg);
        let exec = rand_zkvm::emulator::execute(&p, &input, &[], Tier(22).max_cycles()).unwrap();
        assert!(exec.halted);
        assert_eq!(exec.outputs[0], ours::<MlDsa65>(&pk, CONTEXT, &msg, &sig) as u32);
        assert_eq!(exec.outputs[0], !flip as u32);
        let perms = exec.events.iter().filter(|e| matches!(e.sys, Some(Syscall::Keccak { .. }))).count();
        let modq = exec.events.iter().filter(|e| matches!(e.sys, Some(Syscall::Modq { .. }))).count();
        eprintln!("ml-dsa-65 verify in the rVM: {} cycles, {perms} keccak permutations, {modq} MODQ calls (valid = {})", exec.cycles(), !flip);
        if !flip {
            assert_eq!(modq, 28, "12 NTT + 6 DOT4 + 4 MSUB4 + 6 INTT");
            assert!(exec.cycles() < 200_000, "{} cycles", exec.cycles());
        }
    }
}

#[test]
fn the_mldsa65_guest_rejects_messages_over_64_bytes_and_other_contexts() {
    use crystals_dilithium::ml_dsa_65::Keypair;
    use rand_zkvm::machine::Tier;
    let p = rand_zkvm::guests::compiled::mldsa65_verify();
    let kp = Keypair::generate(Some(&seed32(9, 6))).unwrap();
    let pk = kp.public.to_bytes();
    let run = |msg: &[u8], sig: &[u8]| {
        let exec = rand_zkvm::emulator::execute(&p, &guest_input(&pk, sig, msg), &[], Tier(22).max_cycles()).unwrap();
        exec.outputs[0]
    };
    let m64 = msg_of(9, 64);
    let s64 = kp.sign(&m64, Some(CONTEXT), crystals_dilithium::RandomMode::Deterministic).unwrap();
    assert_eq!(run(&m64, &s64), 1);
    let m65 = msg_of(9, 65);
    let s65 = kp.sign(&m65, Some(CONTEXT), crystals_dilithium::RandomMode::Deterministic).unwrap();
    assert_eq!(run(&m65, &s65), 0);
    let s0 = kp.sign(&m64, None, crystals_dilithium::RandomMode::Deterministic).unwrap();
    assert_eq!(run(&m64, &s0), 0, "the guest's context is `randprotocol`");
}
