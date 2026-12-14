{
  description = "Tamesu HTTP tunnel client and relay";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    { nixpkgs, rust-overlay, ... }:
    let
      inherit (nixpkgs) lib;
      inherit ((lib.importTOML ./Cargo.toml).workspace.package) version;
      src = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.unions [
          ./Cargo.toml
          ./Cargo.lock
          ./crates
        ];
      };
      systems = lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      builds = systems (
        system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ rust-overlay.overlays.default ];
          };
          rust = pkgs.rust-bin.selectLatestNightlyWith (toolchain: toolchain.minimal);
          devRust = rust.override {
            extensions = [
              "clippy"
              "rustfmt"
              "rust-src"
              "rust-analyzer"
            ];
          };
          platform = pkgs.makeRustPlatform {
            cargo = rust;
            rustc = rust;
          };
          nativeBuildInputs = [ pkgs.pkg-config ];
          buildInputs = [ pkgs.aws-lc ];
          package =
            pname:
            platform.buildRustPackage {
              inherit
                pname
                version
                src
                nativeBuildInputs
                buildInputs
                ;
              cargoLock.lockFile = ./Cargo.lock;
              cargoBuildFlags = [ "--package=${pname}" ];
              cargoTestFlags = [
                "--package=${pname}"
                "--package=tamesu_core"
              ];
              meta.mainProgram = pname;
            };
          tamesu = package "tamesu";
          tamesu_server = package "tamesu_server";
        in
        {
          packages = {
            inherit tamesu tamesu_server;
            default = tamesu;
          }
          // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
            docker = pkgs.dockerTools.buildLayeredImage {
              name = "tamesu-server";
              tag = version;
              config = {
                Entrypoint = [ (lib.getExe tamesu_server) ];
                User = "65532:65532";
                Env = [
                  "TAMESU_LISTEN=0.0.0.0:8080"
                  "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
                ];
                ExposedPorts."8080/tcp" = { };
              };
            };
          };
          shell = pkgs.mkShell {
            inherit nativeBuildInputs buildInputs;
            packages = [ devRust ];
            AWS_LC_SYS_USE_SYSTEM = "1";
            RUST_SRC_PATH = "${devRust}/lib/rustlib/src/rust/library";
          };
        }
      );
    in
    {
      packages = systems (system: builds.${system}.packages);
      devShells = systems (system: {
        default = builds.${system}.shell;
      });
    };
}
