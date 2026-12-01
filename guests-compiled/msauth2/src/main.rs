#![no_std]
#![no_main]

//! `msauth2`: the private multisig's M-of-N spend-authority relation with per-signer scheme ids
//! (fullnode #215; `msauth`'s relation, `docs/superpowers/specs/2026-10-11-private-multisig-design.md`
//! §4, extended so one account can mix signers during the move to FIPS 204).
//!
//! Private input (`research/src/msauth.rs`'s `v2::msauth2_inputs`): `msk` at `0..8`, `salt` at
//! `8..16`, `threshold` at `16`, then `M_MAX` slots of `SLOT` words at `17 + SLOT·s`:
//! `[active, index, scheme, pk(488), sig(828), path(32)]`. A scheme uses the leading words of the
//! pk and sig fields it needs (Dilithium2 and ML-DSA-44: 328 and 605; ML-DSA-65: 488 and 828) and
//! ignores the rest. Public input `0..8`: the transaction binding.
//!
//! Schemes (the chain's scheme ids): `1` round-3 Dilithium2 — leaf `H(MS_LEAF, pk)`, exactly
//! `msauth`'s, signature over `"rand-msauth-1" ‖ binding`; `2` ML-DSA-44 and `3` ML-DSA-65 —
//! leaf `H(MS_LEAF2, scheme ‖ pk)` (its own domain word, so no tagged preimage shares a first
//! block with an untagged one: the sponge does not pad), FIPS 204 signature over the same message with context
//! `randprotocol`. Any other scheme word panics. A Dilithium2-only account has the same root, policy,
//! `nk` and commit under `msauth2` as under `msauth`.
//!
//! Otherwise `msauth`'s checks, unchanged: `1 <= threshold <= M_MAX`, every `active` is 0 or 1,
//! active slots carry strictly increasing indices below 16, every active slot's leaf opens to one
//! common root and its signature verifies, at least `threshold` slots are active; then
//! `nk = H(NK_MS, msk ‖ H(MS_POLICY, threshold ‖ root))` and output `0..8` is
//! `H(AUTH, nk ‖ salt)`. Anything else panics (output slot 7 `0xdead_beef`).

use dilithium_core::mldsa::{verify_words_p, CONTEXT};
use dilithium_core::ring::Arena;
use dilithium_core::{verify_words_with, Dilithium2, MlDsa44, MlDsa65, Params};
use guest_sdk::{halt, poseidon2, read_input, read_input_words, read_public, write_output, SyscallKeccak, SyscallRing};

/// The ring arena (21 KiB), in `.bss`, shared by the (sequential) signature checks.
static mut ARENA: Arena = Arena::new();
/// The slot's public key and signature words (also `.bss`), sized for ML-DSA-65.
static mut PKW: [u32; 488] = [0; 488];
static mut SIGW: [u32; 828] = [0; 828];

const M_MAX: usize = 3;
const PK_FIELD: usize = 488;
const SIG_FIELD: usize = 828;
const DEPTH: usize = 4;
const SLOT: usize = 3 + PK_FIELD + SIG_FIELD + 8 * DEPTH;
const N_MAX: u32 = 16;
const AUTH: u32 = 65;
const MS_LEAF: u32 = 66;
/// The tagged (FIPS 204) leaf's domain: `H(MS_LEAF2, scheme ‖ pk)`.
const MS_LEAF2: u32 = 70;
const MS_NODE: u32 = 67;
const MS_POLICY: u32 = 68;
const NK_MS: u32 = 69;
const BUF: usize = 2 + PK_FIELD;
/// Dilithium2 and ML-DSA-44 share their word sizes; ML-DSA-65's fill the fields.
const D2_PK: usize = <Dilithium2 as Params>::PK_WORDS;
const D2_SIG: usize = <Dilithium2 as Params>::SIG_WORDS;
const _: () = assert!(
    D2_PK == 328
        && D2_SIG == 605
        && <MlDsa44 as Params>::PK_WORDS == D2_PK
        && <MlDsa44 as Params>::SIG_WORDS == D2_SIG
        && <MlDsa65 as Params>::PK_WORDS == PK_FIELD
        && <MlDsa65 as Params>::SIG_WORDS == SIG_FIELD
);

/// `H(domain, msg)`: the `POSEIDON2` sponge over `[domain, msg…]`, as `notes::hash` does. Each
/// (domain, scheme) pair is used at one fixed length.
fn h(domain: u32, msg: &[u32], buf: &mut [u32; BUF]) -> [u32; 8] {
    buf[0] = domain;
    buf[1..1 + msg.len()].copy_from_slice(msg);
    // SAFETY: `buf` is a live, exclusively borrowed, 4-aligned array of `BUF` words; the syscall
    // reads `1 + msg.len() <= BUF` words (the copy above already bounds it) and writes 8.
    unsafe { poseidon2(buf.as_mut_ptr(), 1 + msg.len()) }
    let mut o = [0u32; 8];
    o.copy_from_slice(&buf[..8]);
    o
}

/// `H(MS_LEAF2, scheme ‖ pk)` for a tagged scheme.
fn tagged_leaf(scheme: u32, pk: &[u32], buf: &mut [u32; BUF]) -> [u32; 8] {
    buf[0] = MS_LEAF2;
    buf[1] = scheme;
    buf[2..2 + pk.len()].copy_from_slice(pk);
    // SAFETY: as in `h`: `2 + pk.len() <= BUF` words read, 8 written, all inside `buf`.
    unsafe { poseidon2(buf.as_mut_ptr(), 2 + pk.len()) }
    let mut o = [0u32; 8];
    o.copy_from_slice(&buf[..8]);
    o
}

#[no_mangle]
pub extern "C" fn main() -> ! {
    let mut buf = [0u32; BUF];
    let threshold = read_input(16);
    if threshold == 0 || threshold as usize > M_MAX {
        panic!()
    }
    let mut binding = [0u32; 8];
    for i in 0..8 {
        binding[i] = read_public(i as u32);
    }
    let mut msg = [0u8; 45];
    msg[..13].copy_from_slice(b"rand-msauth-1");
    for i in 0..32 {
        msg[13 + i] = (binding[i / 4] >> (8 * (i % 4))) as u8;
    }

    let mut root: Option<[u32; 8]> = None;
    let mut count = 0u32;
    let mut last_index: i32 = -1;
    for s in 0..M_MAX {
        let base = (17 + s * SLOT) as u32;
        let active = read_input(base);
        if active > 1 {
            panic!()
        }
        if active == 0 {
            continue;
        }
        let index = read_input(base + 1);
        if index >= N_MAX || index as i32 <= last_index {
            panic!()
        }
        last_index = index as i32;
        let scheme = read_input(base + 2);
        // SAFETY: single-threaded; these are the only references to PKW / SIGW / ARENA, and they
        // end with this slot's iteration.
        let (pkw, sigw, ar) = unsafe {
            (
                &mut *core::ptr::addr_of_mut!(PKW),
                &mut *core::ptr::addr_of_mut!(SIGW),
                &mut *core::ptr::addr_of_mut!(ARENA),
            )
        };
        let (pk_words, sig_words) = match scheme {
            1 | 2 => (D2_PK, D2_SIG),
            3 => (PK_FIELD, SIG_FIELD),
            _ => panic!(),
        };
        read_input_words(base + 3, &mut pkw[..pk_words]);
        let mut cur = if scheme == 1 {
            h(MS_LEAF, &pkw[..pk_words], &mut buf)
        } else {
            tagged_leaf(scheme, &pkw[..pk_words], &mut buf)
        };
        for lvl in 0..DEPTH {
            let mut sib = [0u32; 8];
            for i in 0..8 {
                sib[i] = read_input(base + (3 + PK_FIELD + SIG_FIELD + lvl * 8 + i) as u32);
            }
            let mut m = [0u32; 16];
            if (index >> lvl) & 1 == 0 {
                m[..8].copy_from_slice(&cur);
                m[8..].copy_from_slice(&sib);
            } else {
                m[..8].copy_from_slice(&sib);
                m[8..].copy_from_slice(&cur);
            }
            cur = h(MS_NODE, &m, &mut buf);
        }
        match root {
            None => root = Some(cur),
            Some(r) if r != cur => panic!(),
            _ => {}
        }
        read_input_words(base + (3 + PK_FIELD) as u32, &mut sigw[..sig_words]);
        let ok = match scheme {
            1 => match (pkw.first_chunk::<D2_PK>(), sigw.first_chunk::<D2_SIG>()) {
                (Some(p), Some(g)) => verify_words_with(&mut SyscallKeccak, &mut SyscallRing, ar, p, &msg, g),
                _ => false,
            },
            2 => verify_words_p::<MlDsa44, _, _>(&mut SyscallKeccak, &mut SyscallRing, ar, &pkw[..D2_PK], CONTEXT, &msg, &sigw[..D2_SIG]),
            _ => verify_words_p::<MlDsa65, _, _>(&mut SyscallKeccak, &mut SyscallRing, ar, &pkw[..], CONTEXT, &msg, &sigw[..]),
        };
        if !ok {
            panic!()
        }
        count += 1;
    }
    if count < threshold {
        panic!()
    }
    let root = root.unwrap_or_else(|| panic!());
    let mut pm = [0u32; 9];
    pm[0] = threshold;
    pm[1..].copy_from_slice(&root);
    let pol = h(MS_POLICY, &pm, &mut buf);
    let mut nm = [0u32; 16];
    for i in 0..8 {
        nm[i] = read_input(i as u32);
    }
    nm[8..].copy_from_slice(&pol);
    let nk = h(NK_MS, &nm, &mut buf);
    let mut cm = [0u32; 16];
    cm[..8].copy_from_slice(&nk);
    for i in 0..8 {
        cm[8 + i] = read_input(8 + i as u32);
    }
    let c = h(AUTH, &cm, &mut buf);
    for i in 0..8 {
        write_output(i as u32, c[i]);
    }
    halt();
}
