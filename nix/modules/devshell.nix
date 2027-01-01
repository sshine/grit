{
  perSystem = { pkgs, ... }: {
    devShells.default = pkgs.mkShell {
      packages = [
        pkgs.cargo
        pkgs.rustc
        pkgs.rustfmt
        pkgs.clippy
        pkgs.rust-analyzer
        pkgs.mold
        pkgs.git
        pkgs.just
        pkgs.kubernetes-helm
        pkgs.nixfmt-rfc-style
        pkgs.secretspec
        pkgs.skopeo
      ];

      RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
    };
  };
}
