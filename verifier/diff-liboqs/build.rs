use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=c/oqs_shim.c");
    println!("cargo:rerun-if-env-changed=LIBOQS_DIR");

    let liboqs_dir = PathBuf::from(env::var("LIBOQS_DIR").unwrap_or_else(|_| "/usr/local".into()));
    let include_dir = liboqs_dir.join("include");
    let header = include_dir.join("oqs").join("oqs.h");
    assert!(
        header.exists(),
        "liboqs header not found at {}; set LIBOQS_DIR to a built liboqs install prefix",
        header.display()
    );

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR is set"));
    let obj_path = out_dir.join("oqs_shim.o");
    let lib_path = out_dir.join("liboqs_shim.a");

    let cc = env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let cc_status = Command::new(&cc)
        .args(["-O2", "-fPIC", "-Wall", "-Wextra", "-Werror", "-c"])
        .arg("-I")
        .arg(&include_dir)
        .arg("c/oqs_shim.c")
        .arg("-o")
        .arg(&obj_path)
        .status()
        .unwrap_or_else(|err| panic!("failed to run C compiler `{cc}`: {err}"));
    assert!(cc_status.success(), "compiling c/oqs_shim.c failed");

    let ar = env::var("AR").unwrap_or_else(|_| "ar".to_string());
    let ar_status = Command::new(&ar)
        .arg("rcs")
        .arg(&lib_path)
        .arg(&obj_path)
        .status()
        .unwrap_or_else(|err| panic!("failed to run archiver `{ar}`: {err}"));
    assert!(ar_status.success(), "archiving liboqs_shim.a failed");

    let lib_dir = ["lib", "lib64"]
        .into_iter()
        .map(|sub| liboqs_dir.join(sub))
        .find(|dir| dir.join("liboqs.a").exists())
        .unwrap_or_else(|| {
            panic!(
                "liboqs.a not found under {}/lib or {}/lib64",
                liboqs_dir.display(),
                liboqs_dir.display()
            )
        });

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=oqs_shim");
    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=static=oqs");
}
