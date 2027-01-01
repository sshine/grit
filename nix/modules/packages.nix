{
  perSystem =
    { pkgs, ... }:
    let
      gritFor =
        buildPkgs:
        buildPkgs.rustPlatform.buildRustPackage {
          pname = "grit";
          version = "0.1.56";
          src = ../..;
          cargoLock = {
            lockFile = ../../Cargo.lock;
            outputHashes = {
              "clocr-0.1.0" = "sha256-ZjISwvVwLyCShSmzDVRURqxprcmDDpPoyd47sQELgG0=";
            };
          };
          nativeBuildInputs = [
            buildPkgs.pkg-config
            buildPkgs.git
            buildPkgs.mold
          ];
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
      workspacePackageFor =
        buildPkgs:
        {
          pname,
          description,
          mainProgram,
          cargoFlags,
        }:
        buildPkgs.rustPlatform.buildRustPackage {
          inherit pname;
          version = "0.1.56";
          src = ../..;
          cargoLock = {
            lockFile = ../../Cargo.lock;
            outputHashes = {
              "clocr-0.1.0" = "sha256-ZjISwvVwLyCShSmzDVRURqxprcmDDpPoyd47sQELgG0=";
            };
          };
          cargoBuildFlags = cargoFlags;
          cargoTestFlags = cargoFlags;
          nativeBuildInputs = [
            buildPkgs.pkg-config
            buildPkgs.git
            buildPkgs.mold
          ];
          buildInputs = [
            buildPkgs.aws-lc
            buildPkgs.sqlite
          ];
          doCheck = buildPkgs.stdenv.buildPlatform.system == buildPkgs.stdenv.hostPlatform.system;
          meta = {
            inherit description mainProgram;
            license = buildPkgs.lib.licenses.asl20;
          };
        };
      whittleFor =
        buildPkgs:
        workspacePackageFor buildPkgs {
          pname = "whittle";
          description = "A stand-alone capability token issuance and attenuation service";
          mainProgram = "whittle";
          cargoFlags = [
            "--package"
            "whittle"
          ];
        };
      gritRunnerFor =
        buildPkgs:
        workspacePackageFor buildPkgs {
          pname = "grit-runner";
          description = "CI runner daemon and in-job executor for Grit";
          mainProgram = "grit-runner";
          cargoFlags = [
            "--package"
            "grit-runner"
          ];
        };
      grit = gritFor pkgs;
      whittle = whittleFor pkgs;
      grit-runner = gritRunnerFor pkgs;
      # A relocatable runner payload: dynamic loader, required libraries and
      # wrapper, so the init container can copy it into a job Pod whose
      # infra/runners image has a different Nix store/glibc.
      grit-runner-bundle =
        pkgs.runCommand "grit-runner-bundle"
          {
            nativeBuildInputs = [
              pkgs.patchelf
              pkgs.glibc.bin
              pkgs.findutils
              pkgs.gnugrep
              pkgs.gawk
            ];
          }
          ''
                    mkdir -p $out/bin $out/lib
                    cp ${grit-runner}/bin/grit-runner $out/bin/grit-runner.real
                    chmod +x $out/bin/grit-runner.real
                    interpreter=$(patchelf --print-interpreter $out/bin/grit-runner.real)
                    cp -L "$interpreter" $out/lib/
                    ldd $out/bin/grit-runner.real | awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^\//) print $i }' | sort -u | while IFS= read -r lib; do
                      target="$out/lib/$(basename "$lib")"
                      if [ ! -e "$target" ]; then
                        cp -L "$lib" "$target"
                      fi
                    done
                    cat > $out/bin/grit-runner <<'EOF'
            #!/bin/sh
            ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
            LD=$(ls "$ROOT"/lib/ld-linux*.so* 2>/dev/null | head -n 1)
            exec "$LD" --library-path "$ROOT/lib" "$ROOT/bin/grit-runner.real" "$@"
            EOF
                    chmod +x $out/bin/grit-runner
          '';
      imageFor =
        buildPkgs:
        let
          imageGrit = gritFor buildPkgs;
        in
        buildPkgs.dockerTools.buildLayeredImage {
          name = "grit";
          tag = "0.1.56";
          contents = [
            imageGrit
            buildPkgs.cacert
          ];
          config = {
            Entrypoint = [ "${imageGrit}/bin/grit" ];
            Cmd = [ "serve" ];
            ExposedPorts = {
              "8081/tcp" = { };
            };
            Env = [
              "SSL_CERT_FILE=${buildPkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
            ];
          };
        };
      grit-image = imageFor pkgs;
      whittle-image = pkgs.dockerTools.buildLayeredImage {
        name = "whittle";
        tag = "0.1.56";
        contents = [
          whittle
          pkgs.cacert
        ];
        config = {
          Entrypoint = [ "${whittle}/bin/whittle" ];
          Cmd = [ "serve" ];
          ExposedPorts = {
            "8080/tcp" = { };
          };
          Env = [
            "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
          ];
        };
      };
      grit-runner-image = pkgs.dockerTools.buildLayeredImage {
        name = "grit-runner";
        tag = "0.1.56";
        contents = [
          pkgs.bash
          pkgs.coreutils
          pkgs.git
          pkgs.cacert
        ];
        extraCommands = ''
          mkdir -p opt/grit-runner-payload
          cp -a ${grit-runner-bundle}/. opt/grit-runner-payload/
        '';
        config = {
          Entrypoint = [ "/opt/grit-runner-payload/bin/grit-runner" ];
          Cmd = [ "execute" ];
          Env = [
            "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
            "PATH=/bin"
          ];
        };
      };
      grit-ci-image = pkgs.dockerTools.buildLayeredImage {
        name = "grit-ci";
        tag = "0.1.56";
        contents = [
          grit-runner
          pkgs.cacert
        ];
        config = {
          Entrypoint = [ "${grit-runner}/bin/grit-ci" ];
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
        whittle = whittle;
        whittle-image = whittle-image;
        grit-runner = grit-runner;
        grit-runner-bundle = grit-runner-bundle;
        grit-runner-image = grit-runner-image;
        grit-ci-image = grit-ci-image;
        default = grit;
      }
      // pkgs.lib.optionalAttrs (pkgs.stdenv.hostPlatform.system == "x86_64-linux") {
        # Cross-compiled CLI artifact for releases without running a full
        # aarch64 build under qemu emulation on the x86_64 release host.
        grit-aarch64-linux = gritFor pkgs.pkgsCross.aarch64-multiplatform;
        grit-image-aarch64-linux = imageFor pkgs.pkgsCross.aarch64-multiplatform;
        whittle-aarch64-linux = whittleFor pkgs.pkgsCross.aarch64-multiplatform;
        grit-runner-aarch64-linux = gritRunnerFor pkgs.pkgsCross.aarch64-multiplatform;
      };
    };
}
