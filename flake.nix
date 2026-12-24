{
  inputs.nixpkgs.url = "https://nixos.org/channels/nixpkgs-unstable/nixexprs.tar.xz";

  inputs.flake-parts.url = "github:hercules-ci/flake-parts";

  inputs.import-tree.url = "github:vic/import-tree";

  outputs = { flake-parts, import-tree, ... }@inputs:
    flake-parts.lib.mkFlake { inherit inputs; }
    (import-tree ./nix/modules);
}
