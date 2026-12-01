//! The verifier generic over the parameter set ([`Params`]): round-3 Dilithium2, FIPS 204
//! ML-DSA-44 and ML-DSA-65 (fullnode #215). Same algorithm as `crystals-dilithium` 2.0.0's
//! `sign/ml_dsa_{44,65}.rs` `verify` (pure mode, `PublicKey::verify` with a context string) and
//! `sign/lvl2.rs` `verify`, on the wire format as little-endian words, over a [`Ring`] in the
//! 21-poly [`Arena`].
//!
//! The Dilithium2 guests do **not** go through this module: they keep
//! [`verify_words_with`](crate::verify_words_with), so their images stay byte for byte what they
//! were. `verify_words_p::<Dilithium2, ..>` is the same verifier and agrees with it on every input
//! (`research/tests/mldsa.rs`).
//!
//! FIPS 204 differences from round 3, all in the parameter set: `tr = H(pk)` is 64 bytes, not 32;
//! `mu = H(tr ‖ 0 ‖ |ctx| ‖ ctx ‖ M)` (Algorithm 2's `M'`, pure mode); `c~` is `lambda / 4` bytes
//! (32 / 48) and all of it seeds `SampleInBall`. ML-DSA-65 adds `gamma1 = 2^19` (20-bit `z`),
//! `gamma2 = (q - 1) / 32` (4-bit `w1`), `K = 6`, `L = 5`.
//!
//! ## Arena plans
//!
//! The chip's ops are `DOT4` (a four-term inner product) and `MSUB4` (four rows, one scalar). The
//! `K = L = 4` sets use Dilithium2's plan (`ring::slot`). ML-DSA-65 (`L = 5`) needs a fifth column
//! and six rows in the same 21 polys:
//!
//! - phase 1, `A z`: `z0..z3` at 0..4, `-z4` at 4, a row's first four entries at 5..9, the fifth
//!   column of four rows at 9..13, `w` at 13..21 (six rows, two scratch). Per row `i`:
//!   `w_i = DOT4(A_i[0..4], z[0..4])`; per group of four rows, `MSUB4(w, -z4, A[..][4])` adds
//!   `z4 · A_i[4]` (subtracting the negation). The second group (rows 4, 5) also writes the two
//!   scratch rows 19, 20 from stale column slots; nothing reads them.
//! - phase 2, `- c t1`: `t1 << d` into 0..6 (z and the rows are dead), `c` at 8,
//!   `MSUB4(w0..4, c, t1[0..4])`, `MSUB4(w4..8, c, t1[4..8])` (slots 6, 7 are stale; their
//!   products land in the scratch rows again).
//!
//! 28 `MODQ` calls per verify (12 NTT, 6 DOT4, 4 MSUB4, 6 INTT) against Dilithium2's 18.
use crate::packing::{barrier, field, unroll16};
use crate::params::{Params, D, Q, SEEDBYTES, SHAKE256_RATE};
use crate::ring::{Arena, Ring};
use crate::{poly, rounding, Keccak, Shake};

pub use crate::params::{Dilithium2, MlDsa44, MlDsa65};

/// The FIPS 204 context string every new ML-DSA scheme signs under (pure mode).
pub const CONTEXT: &[u8; 12] = b"randprotocol";
/// The largest word views among the supported sets (ML-DSA-65's).
pub const MAX_PK_WORDS: usize = 488;
pub const MAX_SIG_WORDS: usize = 828;
/// `K * POLYW1_PACKEDBYTES / 4`: 768 bytes for all three sets.
const W1_WORDS: usize = 192;

const N: usize = 256;

const _: () = assert!(
    <MlDsa65 as Params>::PK_WORDS == MAX_PK_WORDS
        && <MlDsa65 as Params>::SIG_WORDS == MAX_SIG_WORDS
        && <MlDsa44 as Params>::PK_WORDS <= MAX_PK_WORDS
        && <MlDsa44 as Params>::SIG_WORDS <= MAX_SIG_WORDS
        && <MlDsa65 as Params>::K * <MlDsa65 as Params>::POLYW1_PACKEDBYTES == 4 * W1_WORDS
        && <MlDsa44 as Params>::K * <MlDsa44 as Params>::POLYW1_PACKEDBYTES == 4 * W1_WORDS
        && <Dilithium2 as Params>::K * <Dilithium2 as Params>::POLYW1_PACKEDBYTES == 4 * W1_WORDS
);

/// Byte `i` of the little-endian byte view of `w` (`0` past the end).
#[inline(always)]
fn byte(w: &[u32], i: usize) -> u8 {
    match w.get(i >> 2) {
        Some(x) => (x >> (8 * (i & 3))) as u8,
        None => 0,
    }
}

/// `t1 << d` (canonical, `< q`) for one polynomial from its 80 packed words.
fn unpack_t1_poly(o: &mut [u32; N], src: &[u32]) {
    const _: () = assert!(D == 13 && crate::params::POLYT1_PACKEDBYTES == 320);
    for (o, w) in o.as_chunks_mut::<16>().0.iter_mut().zip(src.as_chunks::<5>().0) {
        macro_rules! one {
            ($n:literal) => {
                o[$n] = field::<10, 13, 5, $n>(w);
            };
        }
        unroll16!(one);
    }
}

/// One `z` polynomial as canonical residues of `gamma1 - t` (or of its negation, `NEG`), from its
/// packed words; returns `false` iff some centred coefficient has `|z| >= gamma1 - beta` (the
/// reference's `chknorm > 0`).
fn unpack_z_poly<P: Params, const NEG: bool>(o: &mut [u32; N], src: &[u32]) -> bool {
    let g1 = P::GAMMA1 as u32;
    let b = (P::GAMMA1 - P::BETA) as u32;
    // |gamma1 - t| < B  <=>  t - (gamma1 - B + 1) < 2B - 1 as an unsigned compare.
    let lo = g1 - b + 1;
    let span = 2 * b - 1;
    let mut bad = 0u32;
    macro_rules! put {
        ($o:ident, $n:literal, $t:expr) => {
            let t = $t;
            bad |= (t.wrapping_sub(lo) >= span) as u32;
            let u = if NEG { t as i32 - g1 as i32 } else { g1 as i32 - t as i32 };
            $o[$n] = (u + ((u >> 31) & Q)) as u32;
        };
    }
    if P::GAMMA1 == 1 << 17 {
        // 18-bit fields: 16 coefficients are 9 words.
        for (o, w) in o.as_chunks_mut::<16>().0.iter_mut().zip(src.as_chunks::<9>().0) {
            macro_rules! one {
                ($n:literal) => {
                    put!(o, $n, field::<18, 0, 9, $n>(w));
                };
            }
            unroll16!(one);
        }
    } else {
        // 20-bit fields (gamma1 = 2^19): 16 coefficients are 10 words.
        for (o, w) in o.as_chunks_mut::<16>().0.iter_mut().zip(src.as_chunks::<10>().0) {
            macro_rules! one {
                ($n:literal) => {
                    put!(o, $n, field::<20, 0, 10, $n>(w));
                };
            }
            unroll16!(one);
        }
    }
    bad == 0
}

/// `SampleInBall` from the `c~` words (all `CTILDE_BYTES` of them), into `out` as canonical
/// residues (`-1` as `q - 1`): `challenge_words` with the seed length and `tau` of `P`.
fn challenge_p<P: Params, H: Keccak>(k: &mut H, out: &mut [u32; N], seed: &[u32]) {
    let mut state = Shake::new256(&mut *k);
    state.absorb_words(seed);
    state.finalize();

    let mut buf = [0u32; SHAKE256_RATE / 4];
    state.squeeze_words(&mut buf);

    let mut signs: u64 = buf[0] as u64 | (buf[1] as u64) << 32;
    let mut pos: usize = 8;
    for ch in out.as_chunks_mut::<8>().0 {
        *ch = [0; 8];
        crate::packing::barrier();
    }
    for i in (N - P::TAU)..N {
        let mut b: usize;
        loop {
            if pos >= SHAKE256_RATE {
                state.squeeze_words(&mut buf);
                pos = 0;
            }
            b = (buf[pos >> 2] >> (8 * (pos & 3))) as u8 as usize;
            pos += 1;
            if b <= i {
                break;
            }
        }
        out[i] = out[b];
        out[b] = if signs & 1 == 0 { 1 } else { Q as u32 - 1 };
        signs >>= 1;
    }
}

// ------------------------------------------------------------------- gamma2 = (q - 1) / 32

/// `decompose`'s high part for `gamma2 = (q - 1) / 32`, `a` canonical
/// (`crystals-dilithium` `rounding/lvl3.rs`).
#[inline(always)]
fn high_bits_32(a: u32) -> u32 {
    ((((a + 127) >> 7) * 1025 + (1 << 21)) >> 22) & 15
}

/// `use_hint` for `gamma2 = (q - 1) / 32` (`rounding/lvl3.rs`), `a` canonical.
pub fn use_hint_32(a: i32, hint: i32) -> i32 {
    const G2: i32 = (Q - 1) / 32;
    let a1 = high_bits_32(a as u32) as i32;
    if hint == 0 {
        return a1;
    }
    let mut a0 = a - a1 * 2 * G2;
    a0 -= (((Q - 1) / 2 - a0) >> 31) & Q;
    if a0 > 0 {
        (a1 + 1) & 15
    } else {
        (a1 - 1) & 15
    }
}

/// The high parts of one canonical polynomial, 4 bits each, 8 to a word (`poly/lvl3.rs`
/// `w1_pack` read as little-endian words).
fn w1_pack_words_32(out: &mut [u32; 32], w: &[u32; N]) {
    for (o, c) in out.iter_mut().zip(w.as_chunks::<8>().0) {
        let h = |i: usize| high_bits_32(c[i]);
        *o = h(0) | h(1) << 4 | h(2) << 8 | h(3) << 12 | h(4) << 16 | h(5) << 20 | h(6) << 24 | h(7) << 28;
    }
}

/// Replace coefficient `j`'s nibble by `use_hint(w[j], 1)`.
fn w1_apply_hint_32(out: &mut [u32; 32], w: &[u32; N], j: usize) {
    let v = use_hint_32(w[j] as i32, 1) as u32;
    let sh = 4 * (j & 7);
    out[j >> 3] = out[j >> 3] & !(15 << sh) | v << sh;
}

// ------------------------------------------------------------------- the verifier

/// Walk the hint section (bytes `off..off + OMEGA + K` of the signature's byte view) with
/// `unpack_sig`'s checks, calling `f(poly, index)` for each set hint; `false` on a malformed
/// section (`packing::for_each_hint` for any `K`, `OMEGA`).
fn for_each_hint_p<P: Params>(sig: &[u32], off: usize, mut f: impl FnMut(usize, usize)) -> bool {
    let hb = |j: usize| byte(sig, off + j);
    let mut k: usize = 0;
    for i in 0..P::K {
        let cnt = hb(P::OMEGA + i);
        if cnt < k as u8 || cnt > P::OMEGA as u8 {
            return false;
        }
        for j in k..cnt as usize {
            if j > k && hb(j) <= hb(j - 1) {
                return false;
            }
            f(i, hb(j) as usize);
        }
        k = cnt as usize;
    }
    for j in k..P::OMEGA {
        if hb(j) > 0 {
            return false;
        }
    }
    true
}

/// Verify `sig` on `m` under `pk` with context `ctx`, parameter set `P`, on the little-endian word
/// views (`pk`: `P::PK_WORDS`, `sig`: `P::SIG_WORDS`, the bytes past `P::SIG_BYTES` zero).
/// Accepts exactly what `crystals-dilithium` 2.0.0 accepts: for a FIPS 204 set,
/// `ml_dsa_*::PublicKey::verify(m, sig, Some(ctx))`; for [`Dilithium2`], which has no context,
/// `dilithium2::PublicKey::verify(m, sig)` when `ctx` is empty and `false` otherwise. Returns
/// `false` (never panics) on a wrong length, a context over 255 bytes, a parameter set outside
/// the two arena plans, or nonzero padding.
#[allow(clippy::too_many_arguments)]
pub fn verify_words_p<P: Params, H: Keccak, R: Ring>(
    k: &mut H,
    r: &mut R,
    ar: &mut Arena,
    pk: &[u32],
    ctx: &[u8],
    m: &[u8],
    sig: &[u32],
) -> bool {
    let plan4 = P::K == 4 && P::L == 4;
    let plan65 = P::K == 6 && P::L == 5;
    if !(plan4 || plan65)
        || P::PK_BYTES % 4 != 0
        || P::CTILDE_BYTES % 4 != 0
        || !(P::GAMMA1 == 1 << 17 && P::POLYZ_PACKEDBYTES == 576 || P::GAMMA1 == 1 << 19 && P::POLYZ_PACKEDBYTES == 640)
        || !(P::GAMMA2 == (Q as usize - 1) / 88 && P::POLYW1_PACKEDBYTES == 192
            || P::GAMMA2 == (Q as usize - 1) / 32 && P::POLYW1_PACKEDBYTES == 128)
        || P::K * P::POLYW1_PACKEDBYTES != 4 * W1_WORDS
        || pk.len() != P::PK_WORDS
        || sig.len() != P::SIG_WORDS
        || ctx.len() > 255
        || !P::FIPS204 && !ctx.is_empty()
    {
        return false;
    }
    for i in P::SIG_BYTES..4 * P::SIG_WORDS {
        if byte(sig, i) != 0 {
            return false;
        }
    }
    let (Some(rho), Some(c)) = (pk.first_chunk::<8>(), sig.get(..P::CTILDE_BYTES / 4)) else {
        return false;
    };
    let zw = P::POLYZ_PACKEDBYTES / 4;
    let z_at = |l: usize| &sig[P::CTILDE_BYTES / 4 + zw * l..P::CTILDE_BYTES / 4 + zw * (l + 1)];
    let t1_at = |i: usize| &pk[SEEDBYTES / 4 + 80 * i..SEEDBYTES / 4 + 80 * (i + 1)];

    // z (and its norm check) first: a failure returns before anything else runs.
    let mut ok = true;
    for l in 0..4 {
        ok &= unpack_z_poly::<P, false>(&mut ar.p[l], z_at(l));
    }
    if plan65 {
        ok &= unpack_z_poly::<P, true>(&mut ar.p[4], z_at(4));
    }
    if !ok {
        return false;
    }

    // mu
    let mut tr = [0u32; 16];
    let mut mu = [0u32; 16];
    {
        let mut state = Shake::new256(&mut *k);
        state.absorb_words(pk);
        state.finalize();
        state.squeeze_words(&mut tr[..P::TR_BYTES / 4]);
        let mut state = Shake::new256(&mut *k);
        state.absorb_words(&tr[..P::TR_BYTES / 4]);
        if P::FIPS204 {
            state.absorb(&[0, ctx.len() as u8]);
            state.absorb(ctx);
        }
        state.absorb(m);
        state.finalize();
        state.squeeze_words(&mut mu);
    }

    // w = A z - c t1, in the NTT domain, then back.
    let w0 = if plan4 {
        // Dilithium2's plan: Z 0..4, ROW 4..8, T1 8..12, W 12..16, C 16.
        for i in 0..4 {
            unpack_t1_poly(&mut ar.p[8 + i], t1_at(i));
        }
        challenge_p::<P, H>(k, &mut ar.p[16], c);
        for i in 0..4 {
            r.ntt(ar, i);
        }
        for i in 0..4 {
            for j in 0..4 {
                poly::uniform_words_w(k, &mut ar.p[4 + j], rho, ((i << 8) + j) as u16);
            }
            r.dot4(ar, 12 + i, 4, 0);
        }
        r.ntt(ar, 16);
        for i in 0..4 {
            r.ntt(ar, 8 + i);
        }
        r.msub4(ar, 12, 16, 8);
        12
    } else {
        // The ML-DSA-65 plan (module docs).
        const ZN4: usize = 4;
        const ROW: usize = 5;
        const COL: usize = 9;
        const W: usize = 13;
        const C: usize = 8;
        for i in 0..5 {
            r.ntt(ar, i);
        }
        for g in 0..2 {
            for i in 4 * g..core::cmp::min(4 * g + 4, 6) {
                for j in 0..4 {
                    poly::uniform_words_w(k, &mut ar.p[ROW + j], rho, ((i << 8) + j) as u16);
                }
                r.dot4(ar, W + i, ROW, 0);
                poly::uniform_words_w(k, &mut ar.p[COL + i - 4 * g], rho, ((i << 8) + 4) as u16);
            }
            r.msub4(ar, W + 4 * g, ZN4, COL);
        }
        for i in 0..6 {
            unpack_t1_poly(&mut ar.p[i], t1_at(i));
        }
        challenge_p::<P, H>(k, &mut ar.p[C], c);
        r.ntt(ar, C);
        for i in 0..6 {
            r.ntt(ar, i);
        }
        r.msub4(ar, W, C, 0);
        r.msub4(ar, W + 4, C, 4);
        W
    };
    for i in 0..P::K {
        r.intt(ar, w0 + i);
    }

    // use_hint + w1 pack: the hint = 0 packing, then the hints as patches.
    let mut buf = [0u32; W1_WORDS];
    let hint_off = P::CTILDE_BYTES + P::L * P::POLYZ_PACKEDBYTES;
    let ok = if P::GAMMA2 == (Q as usize - 1) / 88 {
        let (polys, _) = buf.as_chunks_mut::<48>();
        for (i, o) in polys.iter_mut().enumerate() {
            rounding::w1_pack_words(o, &ar.p[w0 + i]);
        }
        for_each_hint_p::<P>(sig, hint_off, |i, j| rounding::w1_apply_hint(&mut polys[i], &ar.p[w0 + i], j))
    } else {
        let (polys, _) = buf.as_chunks_mut::<32>();
        for (i, o) in polys.iter_mut().enumerate() {
            w1_pack_words_32(o, &ar.p[w0 + i]);
        }
        for_each_hint_p::<P>(sig, hint_off, |i, j| w1_apply_hint_32(&mut polys[i], &ar.p[w0 + i], j))
    };
    if !ok {
        return false;
    }

    let mut state = Shake::new256(&mut *k);
    state.absorb_words(&mu);
    state.absorb_words(&buf);
    state.finalize();
    let mut c2 = [0u32; 16];
    state.squeeze_words(&mut c2[..P::CTILDE_BYTES / 4]);
    c2[..P::CTILDE_BYTES / 4] == *c
}

/// [`verify_words_p`] over the byte encodings (`pk`: `P::PK_BYTES`, `sig`: `P::SIG_BYTES`).
#[allow(clippy::too_many_arguments)]
pub fn verify_p<P: Params, H: Keccak, R: Ring>(
    k: &mut H,
    r: &mut R,
    ar: &mut Arena,
    pk: &[u8],
    ctx: &[u8],
    m: &[u8],
    sig: &[u8],
) -> bool {
    if pk.len() != P::PK_BYTES || sig.len() != P::SIG_BYTES || P::PK_WORDS > MAX_PK_WORDS || P::SIG_WORDS > MAX_SIG_WORDS {
        return false;
    }
    let mut pw = [0u32; MAX_PK_WORDS];
    let mut sw = [0u32; MAX_SIG_WORDS];
    for (i, b) in pk.iter().enumerate() {
        pw[i >> 2] |= (*b as u32) << (8 * (i & 3));
    }
    for (i, b) in sig.iter().enumerate() {
        sw[i >> 2] |= (*b as u32) << (8 * (i & 3));
    }
    verify_words_p::<P, H, R>(k, r, ar, &pw[..P::PK_WORDS], ctx, m, &sw[..P::SIG_WORDS])
}
