{
  perSystem =
    { pkgs, ... }:
    let
      gritFor =
        buildPkgs:
        buildPkgs.rustPlatform.buildRustPackage {
          pname = "grit";
          version = "0.1.26";
          src = ../..;
          cargoLock = {
            lockFile = ../../Cargo.lock;
            outputHashes = {
              "clocr-0.1.0" = "sha256-ZjISwvVwLyCShSmzDVRURqxprcmDDpPoyd47sQELgG0=";
            };
          };
          nativeBuildInputs = [ buildPkgs.pkg-config ];
          buildInputs = [
            buildPkgs.aws-lc
            buildPkgs.sqlite
          ];
          doCheck = buildPkgs.stdenv.buildPlatform.system == buildPkgs.stdenv.hostPlatform.system;
          meta = {
            description = "A minimal OIDC-first git forge built on Enroute";
            license = buildPkgs.lib.licenses.asl20;
            mainProgram = "grit";
          };
        };
      grit = gritFor pkgs;
      grit-image = pkgs.dockerTools.buildLayeredImage {
        name = "grit";
        tag = "0.1.26";
        contents = [
          grit
          pkgs.cacert
        ];
        config = {
          Entrypoint = [ "${grit}/bin/grit" ];
          Cmd = [ "serve" ];
          ExposedPorts = {
            "8081/tcp" = { };
          };
          Env = [
            "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
          ];
        };
      };
    in
    {
      packages = {
        grit = grit;
        grit-image = grit-image;
        default = grit;
      }
      // pkgs.lib.optionalAttrs (pkgs.stdenv.hostPlatform.system == "x86_64-linux") {
        # Cross-compiled CLI artifact for releases without running a full
        # aarch64 build under qemu emulation on the x86_64 release host.
        grit-aarch64-linux = gritFor pkgs.pkgsCross.aarch64-multiplatform;
      };
    };
}
