#![no_main]

use libfuzzer_sys::fuzz_target;
use pqcc_ml_dsa::{verify, verify_digest, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, CONTEXT_VAULT};

fn fuzz_param<P: MlDsaParams>(rest: &[u8]) {
    if rest.len() < 6 {
        return;
    }
    let pk_len = u16::from_le_bytes([rest[0], rest[1]]) as usize;
    let sig_len = u16::from_le_bytes([rest[2], rest[3]]) as usize;
    let ctx_len = rest[4] as usize;
    let payload = &rest[5..];

    let pk_end = pk_len.min(payload.len());
    let pk = &payload[..pk_end];
    let after_pk = &payload[pk_end..];

    let sig_end = sig_len.min(after_pk.len());
    let sig = &after_pk[..sig_end];
    let after_sig = &after_pk[sig_end..];

    let ctx_end = ctx_len.min(after_sig.len());
    let ctx = &after_sig[..ctx_end];
    let msg = &after_sig[ctx_end..];

    let _ = verify::<P>(pk, sig, msg, ctx);

    if msg.len() >= 32 {
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&msg[..32]);
        let _ = verify_digest::<P>(pk, sig, &digest, CONTEXT_VAULT);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 3 {
        0 => fuzz_param::<MlDsa44>(rest),
        1 => fuzz_param::<MlDsa65>(rest),
        _ => fuzz_param::<MlDsa87>(rest),
    }
});
