{
  perSystem =
    { pkgs, ... }:
    let
      grit = pkgs.rustPlatform.buildRustPackage {
        pname = "grit";
        version = "0.1.18";
        src = ../..;
        cargoLock.lockFile = ../../Cargo.lock;
        nativeBuildInputs = [ pkgs.pkg-config ];
        buildInputs = [
          pkgs.aws-lc
          pkgs.sqlite
        ];
        doCheck = true;
        meta = {
          description = "A minimal OIDC-first git forge built on Enroute";
          license = pkgs.lib.licenses.asl20;
          mainProgram = "grit";
        };
      };
      grit-image = pkgs.dockerTools.buildLayeredImage {
        name = "grit";
        tag = "0.1.18";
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
      packages.grit = grit;
      packages.grit-image = grit-image;
      packages.default = grit;
    };
}
