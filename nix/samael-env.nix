{ pkgs, lib }:

let
  inherit (pkgs) stdenv;
  ccVersion = lib.getVersion stdenv.cc.cc;
  clangMajorVersion = lib.versions.major ccVersion;
in
{
  nativeBuildInputs = with pkgs; [
    llvmPackages.libclang
    pkg-config
  ];

  buildInputs =
    (with pkgs; [
      libtool
      libxml2
      libxslt
      openssl
      xmlsec
    ])
    ++ lib.optionals stdenv.hostPlatform.isDarwin [
      pkgs.libiconv
    ];

  noDefaultNativeBuildInputs = [ pkgs.pkg-config ];

  noDefaultBuildInputs = [ pkgs.openssl ];

  env = {
    LIBCLANG_PATH = "${pkgs.llvmPackages.libclang.lib}/lib";
    BINDGEN_EXTRA_CLANG_ARGS = ''
      ${builtins.readFile "${stdenv.cc}/nix-support/libc-crt1-cflags"} \
      ${builtins.readFile "${stdenv.cc}/nix-support/libc-cflags"} \
      ${builtins.readFile "${stdenv.cc}/nix-support/cc-cflags"} \
      ${lib.optionalString stdenv.hostPlatform.isDarwin "-idirafter ${pkgs.libiconv}/include"} \
      ${lib.optionalString stdenv.cc.isClang "-idirafter ${lib.getLib stdenv.cc.cc}/lib/clang/${clangMajorVersion}/include"} \
      ${lib.optionalString stdenv.cc.isGNU "-idirafter ${stdenv.cc.cc}/lib/gcc/${stdenv.hostPlatform.config}/${ccVersion}/include"} \
    '';
  };
}
