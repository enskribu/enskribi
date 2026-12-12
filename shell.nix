{ pkgs ? import <nixpkgs> {} }:
pkgs.mkShell {
  packages = with pkgs; [
    cargo rustc rustfmt clippy rust-analyzer
    gcc pkg-config openssl sqlite
    nodejs_22 git monero-cli pnpm claude-code
  ];
  RUST_SRC_PATH = "${pkgs.rust.packages.stable.rustPlatform.rustLibSrc}";
}
