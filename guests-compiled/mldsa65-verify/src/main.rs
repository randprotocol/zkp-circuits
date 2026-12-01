#![no_std]
#![no_main]

use dilithium_core::mldsa::{verify_words_p, CONTEXT};
use dilithium_core::ring::Arena;
use dilithium_core::MlDsa65;
use guest_sdk::{halt, read_input, read_input_words, write_output, SyscallKeccak, SyscallRing};

/// The ring arena (21 KiB), in `.bss`: the stack stays at 64 KiB.
static mut ARENA: Arena = Arena::new();
/// The public key and signature as the words they arrive in, also `.bss`.
static mut PK: [u32; 488] = [0; 488];
static mut SIG: [u32; 828] = [0; 828];

/// FIPS 204 ML-DSA-65 verification (pure mode, context `randprotocol`): the measurement guest of
/// fullnode #215, `dilithium-verify`'s twin.
///
/// Input words: `0..488` the 1 952-byte public key, `488..1316` the 3 309-byte signature (its last
/// word's top three bytes zero), `1316` the message byte length `n` (`n <= 64`), `1317..` the
/// message. Four bytes per word, little-endian. Output slot 0 is `1` on a valid signature and `0`
/// otherwise (also `0` for `n > 64`). Every Keccak-f permutation is the `KECCAK` syscall, every
/// ring operation the `MODQ` syscall.
#[no_mangle]
pub extern "C" fn main() -> ! {
    let n = read_input(1316) as usize;
    if n > 64 {
        write_output(0, 0);
        halt();
    }
    // SAFETY: single-threaded; these are the only references to PK / SIG / ARENA, live for this
    // call.
    let (pk, sig, ar) = unsafe {
        (
            &mut *core::ptr::addr_of_mut!(PK),
            &mut *core::ptr::addr_of_mut!(SIG),
            &mut *core::ptr::addr_of_mut!(ARENA),
        )
    };
    read_input_words(0, pk);
    read_input_words(488, sig);
    let mut msg = [0u8; 64];
    let mut i = 0;
    while i < n {
        msg[i] = (read_input(1317 + (i / 4) as u32) >> (8 * (i % 4))) as u8;
        i += 1;
    }
    let ok = verify_words_p::<MlDsa65, _, _>(&mut SyscallKeccak, &mut SyscallRing, ar, pk, CONTEXT, &msg[..n], sig);
    write_output(0, ok as u32);
    halt();
}
