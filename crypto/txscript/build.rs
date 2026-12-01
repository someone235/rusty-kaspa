fn main() {
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64")
        && std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
    {
        if std::env::var_os("CARGO_FEATURE_CUDA_SCHNORR").is_some() {
            let driver = "static/cuda-schnorr/driver.c";
            println!("cargo:rerun-if-changed={driver}");
            cc::Build::new().file(driver).compile("kaspa_cuda_schnorr");
            println!("cargo:rustc-link-lib=dl");
        }
        let dir = std::path::Path::new("static/s2n-bignum");
        let mut build = cc::Build::new();
        build.include(dir).define("S2N_BN_HIDE_SYMBOLS", None);
        // Other dependencies can include the same upstream routines.
        for name in ["secp256k1_jdouble", "secp256k1_jmixadd", "bignum_mul_p256k1", "bignum_sqr_p256k1", "bignum_modinv"] {
            build.file(dir.join(format!("{name}.S"))).define(name, format!("kaspa_schnorr_{name}").as_str());
        }
        println!("cargo:rerun-if-changed={}", dir.display());
        build.compile("kaspa_schnorr");
    }
}
