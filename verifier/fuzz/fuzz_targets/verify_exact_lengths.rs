#![no_main]

use libfuzzer_sys::fuzz_target;
use pqcc_ml_dsa::{
    public_key_len, signature_len, verify_digest, MlDsa44, MlDsa65, MlDsa87, MlDsaParams,
    CONTEXT_VAULT,
};

fn fuzz_exact<P: MlDsaParams>(rest: &[u8]) {
    let pk_len = public_key_len::<P>();
    let sig_len = signature_len::<P>();
    let needed = pk_len + sig_len + 32;
    if rest.len() < needed {
        return;
    }

    let pk = &rest[..pk_len];
    let sig = &rest[pk_len..pk_len + sig_len];
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&rest[pk_len + sig_len..needed]);

    // Never expects Ok on arbitrary fuzz bytes, and must never panic.
    let _ = verify_digest::<P>(pk, sig, &digest, CONTEXT_VAULT);
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 3 {
        0 => fuzz_exact::<MlDsa44>(rest),
        1 => fuzz_exact::<MlDsa65>(rest),
        _ => fuzz_exact::<MlDsa87>(rest),
    }
});
