//! Round-3 Dilithium2 parameters, from `crystals-dilithium` 2.0.0's `params.rs` and
//! `params/lvl2.rs` (only what verify uses).

// Specification defined constants (params.rs)
pub const Q: i32 = (1 << 23) - (1 << 13) + 1; // prime defining the field
pub const N: i32 = 256; // ring defining polynomial degree
pub const D: i32 = 13; // dropped bits

// Implementation specific values (params.rs)
pub const SEEDBYTES: usize = 32;
pub const CRHBYTES: usize = 64;
pub const POLYT1_PACKEDBYTES: usize = 320;

// Specification defined constants (params/lvl2.rs)
pub const TAU: usize = 39; // number of +-1s in c
pub const GAMMA1: usize = 1 << 17; // y coefficient range
pub const GAMMA2: usize = (Q as usize - 1) / 88; // low-order rounding range
pub const K: usize = 4; // rows in A
pub const L: usize = 4; // columns in A
pub const ETA: usize = 2;
pub const BETA: usize = TAU * ETA;
pub const OMEGA: usize = 80;

// Implementation specific values (params/lvl2.rs)
pub const POLYZ_PACKEDBYTES: usize = 576;
pub const POLYW1_PACKEDBYTES: usize = 192;
pub const POLYVECH_PACKEDBYTES: usize = OMEGA + K;
pub const PUBLICKEYBYTES: usize = SEEDBYTES + K * POLYT1_PACKEDBYTES;
pub const SIGNBYTES: usize = SEEDBYTES + L * POLYZ_PACKEDBYTES + POLYVECH_PACKEDBYTES;

// fips202.rs
pub const SHAKE128_RATE: usize = 168;
pub const SHAKE256_RATE: usize = 136;

// ---------------------------------------------------------------------------------- parameter sets

/// A verifier parameter set: round-3 Dilithium2 and FIPS 204 ML-DSA-44 / ML-DSA-65, values from
/// `crystals-dilithium` 2.0.0's `params/lvl2.rs`, `params/ml_dsa_44.rs` and `params/ml_dsa_65.rs`.
/// The constants above are Dilithium2's and stay what the Dilithium2 guests compile against; this
/// trait is what [`crate::mldsa`]'s generic verifier reads.
///
/// `FIPS204` selects the message representative: round 3 is `mu = H(H(pk)[..32] ‖ M)`, FIPS 204
/// (pure mode, Algorithm 3) is `mu = H(tr ‖ 0 ‖ |ctx| ‖ ctx ‖ M)` with the 64-byte `tr = H(pk)`.
pub trait Params {
    /// Scheme id (`randprotocol` scheme agility: `0x01` legacy Dilithium2, `0x02` ML-DSA-44,
    /// `0x03` ML-DSA-65).
    const SCHEME_ID: u8;
    const FIPS204: bool;
    const K: usize;
    const L: usize;
    const TAU: usize;
    const GAMMA1: usize;
    const GAMMA2: usize;
    const BETA: usize;
    const OMEGA: usize;
    /// `c~` bytes (`lambda / 4`; 32 for round 3).
    const CTILDE_BYTES: usize;
    /// `tr` bytes hashed into `mu` (32 for round 3, 64 for FIPS 204).
    const TR_BYTES: usize;
    const POLYZ_PACKEDBYTES: usize;
    const POLYW1_PACKEDBYTES: usize;
    const PK_BYTES: usize = SEEDBYTES + Self::K * POLYT1_PACKEDBYTES;
    const SIG_BYTES: usize = Self::CTILDE_BYTES + Self::L * Self::POLYZ_PACKEDBYTES + Self::OMEGA + Self::K;
    /// Words of the little-endian word view (`SIG_WORDS` rounds up: ML-DSA-65's 3 309 bytes are
    /// 828 words, the last three bytes zero).
    const PK_WORDS: usize = Self::PK_BYTES / 4;
    const SIG_WORDS: usize = Self::SIG_BYTES.div_ceil(4);
}

/// Round-3 Dilithium2 (the legacy, untagged scheme).
pub enum Dilithium2 {}
/// FIPS 204 ML-DSA-44.
pub enum MlDsa44 {}
/// FIPS 204 ML-DSA-65.
pub enum MlDsa65 {}

impl Params for Dilithium2 {
    const SCHEME_ID: u8 = 0x01;
    const FIPS204: bool = false;
    const K: usize = K;
    const L: usize = L;
    const TAU: usize = TAU;
    const GAMMA1: usize = GAMMA1;
    const GAMMA2: usize = GAMMA2;
    const BETA: usize = BETA;
    const OMEGA: usize = OMEGA;
    const CTILDE_BYTES: usize = SEEDBYTES;
    const TR_BYTES: usize = SEEDBYTES;
    const POLYZ_PACKEDBYTES: usize = POLYZ_PACKEDBYTES;
    const POLYW1_PACKEDBYTES: usize = POLYW1_PACKEDBYTES;
}

impl Params for MlDsa44 {
    const SCHEME_ID: u8 = 0x02;
    const FIPS204: bool = true;
    const K: usize = 4;
    const L: usize = 4;
    const TAU: usize = 39;
    const GAMMA1: usize = 1 << 17;
    const GAMMA2: usize = (Q as usize - 1) / 88;
    const BETA: usize = 39 * 2;
    const OMEGA: usize = 80;
    const CTILDE_BYTES: usize = 32;
    const TR_BYTES: usize = 64;
    const POLYZ_PACKEDBYTES: usize = 576;
    const POLYW1_PACKEDBYTES: usize = 192;
}

impl Params for MlDsa65 {
    const SCHEME_ID: u8 = 0x03;
    const FIPS204: bool = true;
    const K: usize = 6;
    const L: usize = 5;
    const TAU: usize = 49;
    const GAMMA1: usize = 1 << 19;
    const GAMMA2: usize = (Q as usize - 1) / 32;
    const BETA: usize = 49 * 4;
    const OMEGA: usize = 55;
    const CTILDE_BYTES: usize = 48;
    const TR_BYTES: usize = 64;
    const POLYZ_PACKEDBYTES: usize = 640;
    const POLYW1_PACKEDBYTES: usize = 128;
}

const _: () = assert!(
    <Dilithium2 as Params>::PK_BYTES == PUBLICKEYBYTES
        && <Dilithium2 as Params>::SIG_BYTES == SIGNBYTES
        && <MlDsa44 as Params>::PK_BYTES == 1312
        && <MlDsa44 as Params>::SIG_BYTES == 2420
        && <MlDsa65 as Params>::PK_BYTES == 1952
        && <MlDsa65 as Params>::SIG_BYTES == 3309
        && <MlDsa65 as Params>::SIG_WORDS == 828
);
