{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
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

        root = toString ./.;
        relPathOf = path: lib.removePrefix (root + "/") (toString path);
        mkSrc = extra: lib.cleanSourceWith {
          src = ./.;
          filter = path: type:
            let
              relPath = relPathOf path;
            in
            relPath != "fuzz"
            && !lib.hasPrefix "fuzz/" relPath
            && relPath != ".hegel"
            && !lib.hasPrefix ".hegel/" relPath
            && !lib.hasInfix "/.hegel/" relPath
            && !lib.hasSuffix "/.hegel" relPath
            && (
              craneLib.filterCargoSources path type
              || relPath == "README.md"
              || relPath == "LICENSE"
              || lib.hasSuffix "/LICENSE" relPath
              || extra relPath
            );
        };
        src = mkSrc (_: false);
        testSrc = mkSrc (relPath:
          relPath == "clippy.toml"
          || relPath == "CHANGELOG.md"
          || relPath == "MIGRATING.md"
          || relPath == "test_vectors"
          || lib.hasPrefix "test_vectors/" relPath
        );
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
        version = cargoFile.workspace.package.version;
        rustVersion = cargoFile.workspace.package.rust-version;
        msrvVersion = if builtins.length (lib.splitString "." rustVersion) == 2 then "${rustVersion}.0" else rustVersion;
        craneLibMsrv = (crane.mkLib pkgs).overrideToolchain (p: p.rust-bin.stable.${msrvVersion}.default);

        commonArgs = {
          pname = "samael";
          inherit src version;
          strictDeps = true;
          RUSTFLAGS = "-D warnings";
          cargoExtraArgs = "--locked --workspace --all-features";
        };

        # Build *just* the cargo dependencies so CI and checks can reuse them.
        cargoArtifacts = craneLib.buildDepsOnly commonArgs;
        msrvCargoArtifacts = craneLibMsrv.buildDepsOnly (commonArgs // {
          RUSTFLAGS = "";
          doCheck = false;
          buildPhaseCargoCommand = "cargoWithProfile check --locked --workspace --all-features";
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
        devShells.default = craneLib.devShell {
          inputsFrom = [ samael ];
          packages = with pkgs; [
            cargo-audit
            cargo-nextest
            # Only used by fixture generation scripts and the `#[ignore]` `xmlsec_interop` differential test.
            openssl
            xmlsec
          ];
        };

        checks = {
          # Build the workspace as part of `nix flake check`
          inherit samael;

          # Run clippy (denying warnings) across all targets and features
          samael-clippy = craneLib.cargoClippy (commonArgs // {
            src = testSrc;
            inherit cargoArtifacts;
            cargoClippyExtraArgs = "--all-targets -- --deny warnings";
          });

          # Build docs on stable (denying warnings; docs.rs additionally passes --cfg docsrs on nightly)
          samael-doc = craneLib.cargoDoc (commonArgs // {
            inherit cargoArtifacts;
            cargoDocExtraArgs = "--no-deps";
            RUSTDOCFLAGS = "-D warnings";
          });

          # Check formatting
          samael-fmt = craneLib.cargoFmt {
            pname = "samael";
            inherit src version;
            cargoExtraArgs = "--all";
          };

          # Audit dependencies against the locked advisory-db
          samael-audit = craneLib.cargoAudit {
            pname = "samael";
            src = auditSrc;
            inherit version advisory-db;
          };

          # Run tests with cargo-nextest across the workspace
          samael-nextest = craneLib.cargoNextest (commonArgs // {
            src = testSrc;
            inherit cargoArtifacts;
            partitions = 1;
            partitionType = "count";
            HEGEL_DATABASE = "disabled";
            HEGEL_DERANDOMIZE = "true";
            HEGEL_SUPPRESS_HEALTH_CHECK = "too_slow";
          });

          # Verify feature matrix compilation, dependency isolation, unit tests, doctests, and packaging
          samael-features = craneLib.mkCargoDerivation (commonArgs // {
            src = testSrc;
            inherit cargoArtifacts;
            pnameSuffix = "-features";
            doCheck = false;
            doInstallCargoArtifacts = false;
            HEGEL_DATABASE = "disabled";
            HEGEL_DERANDOMIZE = "true";
            HEGEL_SUPPRESS_HEALTH_CHECK = "too_slow";
            buildPhaseCargoCommand = ''
              assert_no_match() {
                local label="$1"
                local pattern="$2"
                local input="$3"
                if printf '%s\n' "$input" | grep -Eq "$pattern"; then
                  echo "ERROR: $label matched forbidden dependency pattern: $pattern" >&2
                  printf '%s\n' "$input" | grep -E "$pattern" >&2
                  exit 1
                fi
              }

              cargoWithProfile check --locked --offline -p samael --no-default-features
              cargoWithProfile check --locked --offline -p samael
              for features in sha1 metadata schema metadata,schema crypto crypto,sha1 cert-builder cert-builder,sp xmlenc xmlenc,sha1 xmlenc,rsa-1-5 schema,xmlenc schema,crypto rsa-1-5 schema,rsa-1-5 sp sp,sha1 sp,rsa-1-5 idp idp,sha1 idp,rsa-1-5 sp,idp sp,idp,rsa-1-5; do
                cargoWithProfile check --locked --offline -p samael --no-default-features -F "$features"
              done

              cargoWithProfile check --locked --offline -p samael-crypto --no-default-features
              cargoWithProfile check --locked --offline -p samael-crypto
              for features in cert-builder cert-builder,xmlenc xmlenc sha1 rsa-1-5 xmlenc,sha1; do
                cargoWithProfile check --locked --offline -p samael-crypto --no-default-features -F "$features"
              done

              meta_schema_tree="$(cargo tree --locked --offline -e normal --prefix none -f '{p}' -p samael --no-default-features -F metadata,schema)"
              assert_no_match "metadata,schema" \
                '^(samael-crypto|rsa|p256|p384|p521|aes|aes-gcm|cbc|sha1|sha2|x509-cert|pkcs1|pkcs8|sec1|spki|der|signature|zeroize|subtle|const-oid|roxmltree|getrandom|flate2|url|openssl|openssl-sys) v' \
                "$meta_schema_tree"

              idp_tree="$(cargo tree --locked --offline -e normal,build --prefix none -f '{p} [{f}]' -p samael --no-default-features -F idp)"
              assert_no_match "idp" \
                '^(aes|aes-gcm|cbc|sha1) v' \
                "$idp_tree"
              assert_no_match "idp (without native/url deps)" \
                '^(libz-sys|zlib-rs|cc|url|openssl|openssl-sys) v' \
                "$idp_tree"
              assert_no_match "idp (without rsa-1-5)" '^samael-crypto v.*(\[|,)rsa-1-5(,|\])' "$idp_tree"

              sp_tree="$(cargo tree --locked --offline -e normal,build --prefix none -f '{p} [{f}]' -p samael --no-default-features -F sp)"
              assert_no_match "sp (without sha1)" '^sha1 v' "$sp_tree"
              assert_no_match "sp (without native/url deps)" \
                '^(libz-sys|zlib-rs|cc|url|openssl|openssl-sys) v' \
                "$sp_tree"
              assert_no_match "sp (without cert-builder or rsa-1-5)" '^samael-crypto v.*(\[|,)(cert-builder|rsa-1-5)(,|\])' "$sp_tree"

              all_normal_tree="$(cargo tree --locked --offline -e normal,build --prefix none -f '{p}' -p samael --all-features)"
              assert_no_match "all-features (without PBT dev-deps)" \
                '^(hegeltest|hegeltest-c|hegeltest-macros|proptest) v' \
                "$all_normal_tree"

              cargoWithProfile test --locked --offline -p samael --no-default-features --lib
              cargoWithProfile test --locked --offline -p samael --no-default-features -F sp --lib
              cargoWithProfile test --locked --offline -p samael --no-default-features -F idp --lib
              cargoWithProfile test --locked --offline -p samael-crypto --no-default-features --lib
              cargoWithProfile test --locked --offline -p samael-crypto --no-default-features -F cert-builder --lib
              cargoWithProfile test --locked --offline -p samael-crypto --no-default-features -F xmlenc --lib
              cargoWithProfile test --locked --offline -p samael --no-default-features -F sp,sha1 --test schema_crypto
              cargoWithProfile test --locked --offline --no-run -p samael --no-default-features -F idp,xmlenc --test xmlsec_interop
              cargoWithProfile test --locked --offline -p samael --no-default-features -F sp,idp,sha1 --test sso_dst
              getrandom_hits="$(grep -rnE '\b(getrandom|SysRng)\b' crates/*/src src tests/sso_dst tests/common | grep -v '^crates/samael-crypto/src/rng\.rs:' | grep -v '^[^:]*:[0-9]*:[[:space:]]*//' | grep -Ev '^[^:]+/(tests\.rs):' || true)"
              assert_no_match "non-test getrandom outside samael-crypto/src/rng.rs" '.' "$getrandom_hits"
              cargoWithProfile test --locked --offline --workspace --all-features --doc
              cargo package --locked --offline --no-verify --allow-dirty --registry crates-io -p samael-core
              for pkg in samael-core samael-metadata samael-schema samael-crypto samael; do
                pkg_list="$(cargo package --locked --offline --allow-dirty --list -p "$pkg")"
                printf '%s\n' "$pkg_list" | grep -qx 'LICENSE' || { echo "ERROR: $pkg package missing LICENSE" >&2; exit 1; }
                printf '%s\n' "$pkg_list" | grep -qx 'README.md' || { echo "ERROR: $pkg package missing README.md" >&2; exit 1; }
                assert_no_match "$pkg package" '^(test_vectors|tests|fuzz|clippy\.toml|flake\.)|(^|/)\.hegel(/|$)' "$pkg_list"
                if [ "$pkg" = "samael" ]; then
                  printf '%s\n' "$pkg_list" | grep -qx 'CHANGELOG.md' || { echo "ERROR: $pkg package missing CHANGELOG.md" >&2; exit 1; }
                  printf '%s\n' "$pkg_list" | grep -qx 'MIGRATING.md' || { echo "ERROR: $pkg package missing MIGRATING.md" >&2; exit 1; }
                fi
              done
            '';
          });

          # Run the `#[ignore]` xmlsec1/openssl CLI differential interoperability test
          samael-xmlsec-diff = craneLib.mkCargoDerivation (commonArgs // {
            src = testSrc;
            inherit cargoArtifacts;
            pnameSuffix = "-xmlsec-diff";
            nativeBuildInputs = with pkgs; [
              openssl
              xmlsec
            ];
            doCheck = false;
            doInstallCargoArtifacts = false;
            buildPhaseCargoCommand = "cargoWithProfile test --locked --offline -p samael --all-features --test xmlsec_interop -- --ignored";
          });

          # Verify compilation against the declared MSRV
          samael-msrv = craneLibMsrv.mkCargoDerivation (commonArgs // {
            cargoArtifacts = msrvCargoArtifacts;
            pnameSuffix = "-msrv";
            RUSTFLAGS = "";
            doCheck = false;
            buildPhaseCargoCommand = "cargoWithProfile check --locked --offline --workspace --all-features";
            doInstallCargoArtifacts = false;
          });
        };
      });
}
