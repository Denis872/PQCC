//! Differential test harness comparing `pqcc_ml_dsa` (RustCrypto `ml-dsa`) against `liboqs`.
//!
//! Exercises ML-DSA-44, ML-DSA-65, and ML-DSA-87 across valid cross-signed signatures
//! (Rust -> liboqs and liboqs -> Rust), mutated keys/signatures/messages/contexts,
//! pure random exact-length inputs, and invalid signature lengths.

use std::env;
use std::ffi::{c_int, c_void};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Instant;

use pqcc_ml_dsa::{
    public_key_from_seed, public_key_len, sign_deterministic, signature_len, verify, MlDsa44,
    MlDsa65, MlDsa87, MlDsaParams, CONTEXT_VAULT, MAX_CONTEXT_LEN,
};

extern "C" {
    fn pqcc_oqs_init();
    fn pqcc_oqs_destroy();
    fn pqcc_oqs_new(param_set: c_int) -> *mut c_void;
    fn pqcc_oqs_free(sig: *mut c_void);
    fn pqcc_oqs_lengths(
        sig: *const c_void,
        pk_len: *mut usize,
        sk_len: *mut usize,
        sig_len: *mut usize,
    );
    fn pqcc_oqs_keypair(sig: *const c_void, pk: *mut u8, sk: *mut u8) -> c_int;
    fn pqcc_oqs_sign(
        sig: *const c_void,
        signature: *mut u8,
        signature_len: *mut usize,
        message: *const u8,
        message_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sk: *const u8,
    ) -> c_int;
    fn pqcc_oqs_verify(
        sig: *const c_void,
        message: *const u8,
        message_len: usize,
        signature: *const u8,
        signature_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        pk: *const u8,
    ) -> c_int;
}

struct OqsGlobal;

impl OqsGlobal {
    fn init() -> Self {
        // SAFETY: Called once on the main thread before spawning workers.
        unsafe { pqcc_oqs_init() };
        Self
    }
}

impl Drop for OqsGlobal {
    fn drop(&mut self) {
        // SAFETY: Called once on the main thread after all workers have joined.
        unsafe { pqcc_oqs_destroy() };
    }
}

struct OqsSig {
    ptr: *mut c_void,
    pk_len: usize,
    sk_len: usize,
    sig_len: usize,
}

impl OqsSig {
    fn new<P: MlDsaParams>(param_set: i32) -> Self {
        // SAFETY: Initializes an immutable OQS_SIG handle for a known ML-DSA parameter set.
        let ptr = unsafe { pqcc_oqs_new(param_set) };
        assert!(
            !ptr.is_null(),
            "liboqs could not initialize ML-DSA-{param_set} with context string support"
        );

        let mut pk_len = 0usize;
        let mut sk_len = 0usize;
        let mut sig_len = 0usize;
        // SAFETY: `ptr` is valid and the out pointers are valid stack locals.
        unsafe { pqcc_oqs_lengths(ptr, &mut pk_len, &mut sk_len, &mut sig_len) };

        assert_eq!(
            pk_len,
            public_key_len::<P>(),
            "pk length mismatch for {param_set}"
        );
        assert_eq!(
            sig_len,
            signature_len::<P>(),
            "sig length mismatch for {param_set}"
        );

        Self {
            ptr,
            pk_len,
            sk_len,
            sig_len,
        }
    }

    fn keypair(&self) -> (Vec<u8>, Vec<u8>) {
        let mut pk = vec![0u8; self.pk_len];
        let mut sk = vec![0u8; self.sk_len];
        // SAFETY: Buffers have the exact lengths reported by liboqs.
        let rc = unsafe { pqcc_oqs_keypair(self.ptr, pk.as_mut_ptr(), sk.as_mut_ptr()) };
        assert_eq!(rc, 0, "OQS_SIG_keypair failed");
        (pk, sk)
    }

    fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> Vec<u8> {
        assert_eq!(sk.len(), self.sk_len);
        let mut sig = vec![0u8; self.sig_len];
        let mut sig_len = 0usize;
        // SAFETY: All slices have valid pointers and explicit lengths.
        let rc = unsafe {
            pqcc_oqs_sign(
                self.ptr,
                sig.as_mut_ptr(),
                &mut sig_len,
                msg.as_ptr(),
                msg.len(),
                ctx.as_ptr(),
                ctx.len(),
                sk.as_ptr(),
            )
        };
        assert_eq!(rc, 0, "OQS_SIG_sign_with_ctx_str failed");
        assert_eq!(sig_len, self.sig_len);
        sig
    }

    fn verify(&self, pk: &[u8], sig: &[u8], msg: &[u8], ctx: &[u8]) -> bool {
        // SAFETY: liboqs requires `pk` to have at least `length_public_key` bytes; `sig`,
        // `msg`, and `ctx` take explicit lengths.
        assert_eq!(pk.len(), self.pk_len, "liboqs requires exact-length pk");
        unsafe {
            pqcc_oqs_verify(
                self.ptr,
                msg.as_ptr(),
                msg.len(),
                sig.as_ptr(),
                sig.len(),
                ctx.as_ptr(),
                ctx.len(),
                pk.as_ptr(),
            ) == 1
        }
    }
}

impl Drop for OqsSig {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated by `pqcc_oqs_new`.
        unsafe { pqcc_oqs_free(self.ptr) };
    }
}

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_usize(&mut self, max_exclusive: usize) -> usize {
        if max_exclusive == 0 {
            return 0;
        }
        (self.next_u64() as usize) % max_exclusive
    }

    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&bytes[..n]);
        }
    }

    fn vec(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.fill(&mut out);
        out
    }
}

struct Scratch {
    pk: Vec<u8>,
    sig: Vec<u8>,
    msg: Vec<u8>,
    ctx: Vec<u8>,
}

impl Scratch {
    fn new() -> Self {
        Self {
            pk: Vec::with_capacity(2_600),
            sig: Vec::with_capacity(4_800),
            msg: Vec::with_capacity(128),
            ctx: Vec::with_capacity(260),
        }
    }
}

struct ParamFixture<P: MlDsaParams> {
    oqs: OqsSig,
    rust_pk: Vec<u8>,
    rust_sig: Vec<u8>,
    oqs_pk: Vec<u8>,
    oqs_sig: Vec<u8>,
    valid_msg: Vec<u8>,
    valid_ctx: Vec<u8>,
    _marker: core::marker::PhantomData<P>,
}

impl<P: MlDsaParams> ParamFixture<P> {
    fn new(param: i32, rng: &mut Rng) -> Self {
        let oqs = OqsSig::new::<P>(param);
        let (oqs_pk, oqs_sk) = oqs.keypair();
        let mut seed = [0u8; 32];
        rng.fill(&mut seed);
        let mut rust_pk = vec![0u8; oqs.pk_len];
        public_key_from_seed::<P>(&seed, &mut rust_pk).unwrap();

        let valid_msg = rng.vec(32);
        let valid_ctx = CONTEXT_VAULT.to_vec();

        let mut rust_sig = vec![0u8; oqs.sig_len];
        sign_deterministic::<P>(&seed, &valid_msg, &valid_ctx, &mut rust_sig).unwrap();
        let oqs_sig = oqs.sign(&oqs_sk, &valid_msg, &valid_ctx);

        Self {
            oqs,
            rust_pk,
            rust_sig,
            oqs_pk,
            oqs_sig,
            valid_msg,
            valid_ctx,
            _marker: core::marker::PhantomData,
        }
    }

    fn refresh(&mut self, rng: &mut Rng) {
        let mut seed = [0u8; 32];
        rng.fill(&mut seed);
        public_key_from_seed::<P>(&seed, &mut self.rust_pk).unwrap();

        let msg_len = if rng.gen_usize(2) == 0 {
            32
        } else {
            rng.gen_usize(129)
        };
        match rng.gen_usize(4) {
            0 => {
                self.valid_ctx.clear();
                self.valid_ctx.extend_from_slice(CONTEXT_VAULT);
            }
            1 => self.valid_ctx.clear(),
            _ => {
                let len = rng.gen_usize(MAX_CONTEXT_LEN + 1);
                self.valid_ctx = rng.vec(len);
            }
        }
        self.valid_msg = rng.vec(msg_len);

        sign_deterministic::<P>(&seed, &self.valid_msg, &self.valid_ctx, &mut self.rust_sig)
            .unwrap();

        let (oqs_pk, oqs_sk) = self.oqs.keypair();
        self.oqs_pk = oqs_pk;
        self.oqs_sig = self.oqs.sign(&oqs_sk, &self.valid_msg, &self.valid_ctx);
    }

    fn run_case(
        &mut self,
        param: i32,
        iter: u64,
        rng: &mut Rng,
        scratch: &mut Scratch,
    ) -> Result<bool, String> {
        // Periodically generate fresh keys and verify both cross-signed pairs.
        if iter.is_multiple_of(100) {
            self.refresh(rng);

            let r_rust = verify::<P>(
                &self.rust_pk,
                &self.rust_sig,
                &self.valid_msg,
                &self.valid_ctx,
            )
            .is_ok();
            let o_rust = self.oqs.verify(
                &self.rust_pk,
                &self.rust_sig,
                &self.valid_msg,
                &self.valid_ctx,
            );
            if !r_rust || !o_rust {
                return Err(format!(
                    "ML-DSA-{param} case {iter} (rust-signed positive): rust={r_rust}, liboqs={o_rust}"
                ));
            }

            let r_oqs = verify::<P>(
                &self.oqs_pk,
                &self.oqs_sig,
                &self.valid_msg,
                &self.valid_ctx,
            )
            .is_ok();
            let o_oqs = self.oqs.verify(
                &self.oqs_pk,
                &self.oqs_sig,
                &self.valid_msg,
                &self.valid_ctx,
            );
            if !r_oqs || !o_oqs {
                return Err(format!(
                    "ML-DSA-{param} case {iter} (liboqs-signed positive): rust={r_oqs}, liboqs={o_oqs}"
                ));
            }
            return Ok(true);
        }

        let use_oqs_pair = (iter & 1) == 0;
        let base_pk = if use_oqs_pair {
            &self.oqs_pk
        } else {
            &self.rust_pk
        };
        let base_sig = if use_oqs_pair {
            &self.oqs_sig
        } else {
            &self.rust_sig
        };
        let mask = (rng.next_u64() as u8) | 1;

        let (category, pk, sig, msg, ctx): (&str, &[u8], &[u8], &[u8], &[u8]) = match iter % 5 {
            1 => {
                // Bit-flip in signature.
                scratch.sig.clear();
                scratch.sig.extend_from_slice(base_sig);
                let idx = rng.gen_usize(scratch.sig.len());
                scratch.sig[idx] ^= mask;
                (
                    "mutated_sig",
                    base_pk.as_slice(),
                    scratch.sig.as_slice(),
                    self.valid_msg.as_slice(),
                    self.valid_ctx.as_slice(),
                )
            }
            2 => {
                // Bit-flip in pk, msg, or context / >255 ctx.
                match rng.gen_usize(3) {
                    0 => {
                        scratch.pk.clear();
                        scratch.pk.extend_from_slice(base_pk);
                        let idx = rng.gen_usize(scratch.pk.len());
                        scratch.pk[idx] ^= mask;
                        (
                            "mutated_pk",
                            scratch.pk.as_slice(),
                            base_sig.as_slice(),
                            self.valid_msg.as_slice(),
                            self.valid_ctx.as_slice(),
                        )
                    }
                    1 => {
                        scratch.msg.clear();
                        scratch.msg.extend_from_slice(&self.valid_msg);
                        if scratch.msg.is_empty() {
                            scratch.msg.push(mask);
                        } else {
                            let idx = rng.gen_usize(scratch.msg.len());
                            scratch.msg[idx] ^= mask;
                        }
                        (
                            "mutated_msg",
                            base_pk.as_slice(),
                            base_sig.as_slice(),
                            scratch.msg.as_slice(),
                            self.valid_ctx.as_slice(),
                        )
                    }
                    _ => {
                        let bad_len = if rng.gen_usize(4) == 0 {
                            MAX_CONTEXT_LEN + 1
                        } else {
                            self.valid_ctx.len().max(1)
                        };
                        scratch.ctx.clear();
                        scratch.ctx.extend_from_slice(&self.valid_ctx);
                        if scratch.ctx.len() < bad_len {
                            scratch.ctx.resize(bad_len, mask);
                        } else {
                            let idx = rng.gen_usize(scratch.ctx.len());
                            scratch.ctx[idx] ^= mask;
                        }
                        (
                            "mutated_ctx",
                            base_pk.as_slice(),
                            base_sig.as_slice(),
                            self.valid_msg.as_slice(),
                            scratch.ctx.as_slice(),
                        )
                    }
                }
            }
            3 => {
                // Pure random exact-length pk and sig.
                scratch.pk.resize(self.oqs.pk_len, 0);
                scratch.sig.resize(self.oqs.sig_len, 0);
                let msg_len = rng.gen_usize(96);
                let ctx_len = rng.gen_usize(MAX_CONTEXT_LEN + 1);
                scratch.msg.resize(msg_len, 0);
                scratch.ctx.resize(ctx_len, 0);
                rng.fill(&mut scratch.pk);
                rng.fill(&mut scratch.sig);
                rng.fill(&mut scratch.msg);
                rng.fill(&mut scratch.ctx);
                (
                    "random_exact",
                    scratch.pk.as_slice(),
                    scratch.sig.as_slice(),
                    scratch.msg.as_slice(),
                    scratch.ctx.as_slice(),
                )
            }
            _ => {
                // Wrong signature length with valid-length pk.
                let bad_sig_len = match rng.gen_usize(4) {
                    0 => 0,
                    1 => self.oqs.sig_len - 1,
                    2 => self.oqs.sig_len + 1,
                    _ => rng.gen_usize(self.oqs.sig_len + 128),
                };
                scratch.sig.resize(bad_sig_len, 0);
                rng.fill(&mut scratch.sig);
                (
                    "wrong_sig_len",
                    base_pk.as_slice(),
                    scratch.sig.as_slice(),
                    self.valid_msg.as_slice(),
                    self.valid_ctx.as_slice(),
                )
            }
        };

        let rust_ok = verify::<P>(pk, sig, msg, ctx).is_ok();
        let oqs_ok = self.oqs.verify(pk, sig, msg, ctx);
        if rust_ok != oqs_ok {
            return Err(format!(
                "ML-DSA-{param} case {iter} ({category}): rust={rust_ok}, liboqs={oqs_ok}"
            ));
        }
        Ok(rust_ok)
    }
}

fn parse_args() -> (u64, u64, usize) {
    let mut count = 1_000_000u64;
    let mut seed = 0x5051_4343_4449_4646u64;
    let mut threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);

    let mut args = env::args().skip(1);
    while let Some(flag) = args.next() {
        let val = args
            .next()
            .unwrap_or_else(|| panic!("missing value for {flag}"));
        match flag.as_str() {
            "--count" => count = val.parse().expect("valid --count"),
            "--seed" => {
                seed = u64::from_str_radix(val.trim_start_matches("0x"), 16)
                    .or_else(|_| val.parse())
                    .expect("valid --seed");
            }
            "--threads" => threads = val.parse::<usize>().expect("valid --threads").max(1),
            other => panic!("unknown flag: {other}"),
        }
    }
    (count, seed, threads)
}

fn main() -> ExitCode {
    let _oqs = OqsGlobal::init();
    let (count, seed, threads) = parse_args();
    let started = Instant::now();

    let abort = AtomicBool::new(false);
    let positive_agreed = AtomicU64::new(0);
    let negative_agreed = AtomicU64::new(0);
    let mismatches = AtomicU64::new(0);

    let per_worker = count / (threads as u64);
    let extra = count % (threads as u64);

    thread::scope(|scope| {
        for worker in 0..threads {
            let worker_count = per_worker + u64::from((worker as u64) < extra);
            let worker_seed = seed ^ ((worker as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let abort_ref = &abort;
            let pos_ref = &positive_agreed;
            let neg_ref = &negative_agreed;
            let mis_ref = &mismatches;

            scope.spawn(move || {
                let mut rng = Rng::new(worker_seed);
                let mut f44 = ParamFixture::<MlDsa44>::new(44, &mut rng);
                let mut f65 = ParamFixture::<MlDsa65>::new(65, &mut rng);
                let mut f87 = ParamFixture::<MlDsa87>::new(87, &mut rng);

                let mut scratch = Scratch::new();
                let mut local_pos = 0u64;
                let mut local_neg = 0u64;

                for iter in 0..worker_count {
                    if abort_ref.load(Ordering::Relaxed) {
                        break;
                    }
                    let outcome = match (iter + worker as u64) % 3 {
                        0 => f44.run_case(44, iter, &mut rng, &mut scratch),
                        1 => f65.run_case(65, iter, &mut rng, &mut scratch),
                        _ => f87.run_case(87, iter, &mut rng, &mut scratch),
                    };

                    match outcome {
                        Ok(true) => local_pos += 1,
                        Ok(false) => local_neg += 1,
                        Err(msg) => {
                            eprintln!("DISCREPANCY: {msg}");
                            mis_ref.fetch_add(1, Ordering::Relaxed);
                            abort_ref.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                }

                pos_ref.fetch_add(local_pos, Ordering::Relaxed);
                neg_ref.fetch_add(local_neg, Ordering::Relaxed);
            });
        }
    });

    let elapsed_ms = started.elapsed().as_millis();
    let total_mismatches = mismatches.load(Ordering::Relaxed);
    let pos = positive_agreed.load(Ordering::Relaxed);
    let neg = negative_agreed.load(Ordering::Relaxed);

    println!(
        "{{\"count\":{},\"positive_agreed\":{},\"negative_agreed\":{},\"mismatches\":{},\"elapsed_ms\":{}}}",
        pos + neg,
        pos,
        neg,
        total_mismatches,
        elapsed_ms
    );

    if total_mismatches > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
