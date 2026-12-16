//!
//! XmlSec Bindings Generation
//!
use bindgen::Builder as BindgenBuilder;
use std::env;
use std::path::PathBuf;

const BINDINGS: &str = "xmlsec_bindings.rs";

fn main() {
    println!("cargo::rerun-if-changed=bindings.h");
    println!("cargo::rerun-if-env-changed=PKG_CONFIG_PATH");
    println!("cargo::rerun-if-env-changed=PKG_CONFIG_SYSROOT_DIR");
    println!("cargo::rerun-if-env-changed=LIBCLANG_PATH");
    println!("cargo::rerun-if-env-changed=BINDGEN_EXTRA_CLANG_ARGS");

    if env::var_os("CARGO_FEATURE_XMLSEC").is_none() {
        return;
    }

    let library = pkg_config::Config::new()
        .probe("xmlsec1-openssl")
        .expect(
            "Could not find xmlsec1-openssl using pkg-config; install xmlsec1 with OpenSSL development files",
        );

    let mut builder = BindgenBuilder::default()
        .header("bindings.h")
        .allowlist_item("(xmlSec|XMLSEC).*")
        .allowlist_type("xmlNode")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .layout_tests(true)
        .generate_comments(false);

    for path in &library.include_paths {
        builder = builder.clang_arg(format!("-I{}", path.display()));
    }

    for (name, value) in &library.defines {
        // Always bind directly to the OpenSSL backend rather than runtime dlopen plugins.
        if name == "XMLSEC_CRYPTO_DYNAMIC_LOADING" {
            continue;
        }
        builder = builder.clang_arg(match value {
            Some(value) => format!("-D{name}={value}"),
            None => format!("-D{name}"),
        });
    }

    builder = builder.clang_arg("-DXMLSEC_NO_CRYPTO_DYNAMIC_LOADING=1");

    let path_out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR must be set by Cargo"));
    let bindings = builder
        .generate()
        .expect("Unable to generate xmlsec1 bindings (is libclang installed?)");

    bindings
        .write_to_file(path_out.join(BINDINGS))
        .expect("Could not write xmlsec1 bindings");
}
