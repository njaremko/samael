{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.11";
    flake-utils.url = "github:numtide/flake-utils";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs = {
        nixpkgs.follows = "nixpkgs";
      };
    };
    crane = {
      url = "github:ipetkov/crane";
    };
    advisory-db = {
      url = "github:rustsec/advisory-db";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, flake-utils, rust-overlay, crane, advisory-db }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        overlays = [
          (import rust-overlay)
          (final: _prev: {
            rust-toolchain = final.rust-bin.stable.latest.default.override {
              extensions = [ "rustfmt" "clippy" "rust-src" ];
            };
          })
        ];
        pkgs = import nixpkgs {
          inherit system overlays;
        };
        craneLib = (crane.mkLib pkgs).overrideToolchain (p: p.rust-toolchain);
        inherit (pkgs) lib;
        samaelEnv = import ./nix/samael-env.nix { inherit pkgs lib; };
        root = toString ./.;
        relPathOf = path: lib.removePrefix (root + "/") (toString path);
        isBaseSource = path: type:
          craneLib.filterCargoSources path type || relPathOf path == "bindings.h";
        src = lib.cleanSourceWith {
          src = ./.;
          filter = isBaseSource;
        };
        testSrc = lib.cleanSourceWith {
          src = ./.;
          filter = path: type:
            let
              relPath = relPathOf path;
            in
            isBaseSource path type
            || relPath == "test_vectors"
            || lib.hasPrefix "test_vectors/" relPath;
        };
        auditSrc = lib.cleanSourceWith {
          src = ./.;
          filter = path: _type:
            let
              relPath = relPathOf path;
            in
            relPath == "Cargo.toml"
            || relPath == "Cargo.lock"
            || relPath == ".cargo"
            || relPath == ".cargo/audit.toml";
        };
        cargoFile = builtins.fromTOML (builtins.readFile ./Cargo.toml);
        commonArgs = samaelEnv.env // {
          pname = "samael";
          inherit src;
          version = cargoFile.package.version;

          nativeBuildInputs = samaelEnv.nativeBuildInputs;
          buildInputs = samaelEnv.buildInputs;
        };
        noDefaultArgs = {
          pname = "samael";
          inherit src;
          version = cargoFile.package.version;
          cargoExtraArgs = "--locked --no-default-features";

          nativeBuildInputs = samaelEnv.noDefaultNativeBuildInputs;
          buildInputs = samaelEnv.noDefaultBuildInputs;
        };
        msrvVersion = "${cargoFile.package.rust-version}.0";
        craneLibMsrv = (crane.mkLib pkgs).overrideToolchain (p: p.rust-bin.stable.${msrvVersion}.default);
        # Build *just* the cargo dependencies so CI and checks can reuse them.
        cargoArtifacts = craneLib.buildDepsOnly commonArgs;
        noDefaultCargoArtifacts = craneLib.buildDepsOnly noDefaultArgs;
        msrvCargoArtifacts = craneLibMsrv.buildDepsOnly (commonArgs // {
          doCheck = false;
          buildPhaseCargoCommand = "cargoWithProfile check --locked";
        });
        samael = craneLib.buildPackage (commonArgs // {
          inherit cargoArtifacts;
          doCheck = false;
        });
      in
      {
        # `nix build`
        packages.default = samael;

        # `nix develop`
        devShells.default = craneLib.devShell (samaelEnv.env // {
          inputsFrom = [ samael ];
          packages = with pkgs; [
            cargo-audit
            cargo-nextest
          ];
        });

        checks = {
          # Build the crate as part of `nix flake check`
          inherit samael;

          # Run clippy (denying warnings) with default features
          samael-clippy = craneLib.cargoClippy (commonArgs // {
            src = testSrc;
            inherit cargoArtifacts;
            cargoClippyExtraArgs = "--all-targets -- --deny warnings";
          });

          # Run clippy (denying warnings) without default features (isolated from xmlsec/libxml2/libclang)
          samael-no-default-features-clippy = craneLib.cargoClippy (noDefaultArgs // {
            src = testSrc;
            cargoArtifacts = noDefaultCargoArtifacts;
            cargoClippyExtraArgs = "--all-targets -- --deny warnings";
          });

          # Build docs (denying warnings)
          # `samael-doctest` is omitted while the crate has no doctests; `cargoDoc`
          # runs on both feature sets, and `samael-doctest` can be re-added once doctests exist.
          samael-doc = craneLib.cargoDoc (commonArgs // {
            inherit cargoArtifacts;
            RUSTDOCFLAGS = "-D warnings";
          });

          # Build docs without default features (mirroring docs.rs)
          samael-no-default-features-doc = craneLib.cargoDoc (noDefaultArgs // {
            cargoArtifacts = noDefaultCargoArtifacts;
            RUSTDOCFLAGS = "-D warnings";
          });

          # Check formatting
          samael-fmt = craneLib.cargoFmt {
            inherit src;
          };

          # Audit dependencies against the locked advisory-db
          samael-audit = craneLib.cargoAudit {
            src = auditSrc;
            inherit advisory-db;
          };

          # Run tests with cargo-nextest (default features)
          samael-nextest = craneLib.cargoNextest (commonArgs // {
            src = testSrc;
            inherit cargoArtifacts;
            partitions = 1;
            partitionType = "count";
          });

          # Run tests without default features (isolated from xmlsec/libxml2/libclang)
          samael-no-default-features = craneLib.cargoTest (noDefaultArgs // {
            src = testSrc;
            cargoArtifacts = noDefaultCargoArtifacts;
          });

          # Verify compilation against the declared MSRV
          samael-msrv = craneLibMsrv.mkCargoDerivation (commonArgs // {
            cargoArtifacts = msrvCargoArtifacts;
            pnameSuffix = "-msrv";
            buildPhaseCargoCommand = "cargoWithProfile check --locked";
            doInstallCargoArtifacts = false;
          });
        };
      });
}
