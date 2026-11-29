{
  description =
    "syncthing-plane: a registry-driven control plane for Syncthing (st-registry, syncthing-converge, syncthing-plane-exporter, syncthing-plane-api).";

  # nixpkgs pins the interpreter, Syncthing for the real-daemon tests, and the
  # `checks` test run. A consumer should set
  # `inputs.syncthing-plane.inputs.nixpkgs.follows = "nixpkgs";` to avoid a
  # second nixpkgs closure.
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "aarch64-darwin" "aarch64-linux" "x86_64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      fs = nixpkgs.lib.fileset;

      # The tool is four modules and one schema. Each script imports
      # registry_model from its own directory, and registry_model reads the
      # schema from beside itself, so the five files stay in one directory.
      toolFiles = fs.unions [
        ./registry_model.py
        ./st_registry.py
        ./syncthing_converge.py
        ./syncthing_plane_api.py
        ./registry.schema.json
      ];
      # The exporter is one more file. It imports nothing from the tool, so
      # the package puts it beside the tool modules.
      exporterScript = ./exporter/syncthing_exporter.py;
      packageSrc = fs.toSource { root = ./.; fileset = fs.unions [ toolFiles exporterScript ]; };

      # The tests read the tool, the exporter, the dashboard, the scrub gate,
      # the image check, the examples, and this file for the image config.
      testSrc = fs.toSource { root = ./.; fileset = fs.unions [ toolFiles ./exporter ./dashboards ./tests ./ci ./nix/image_check.py ./examples ./flake.nix ]; };

      # Command name -> script.
      commands = {
        st-registry = "st_registry.py";
        syncthing-converge = "syncthing_converge.py";
        syncthing-plane-exporter = "syncthing_exporter.py";
        syncthing-plane-api = "syncthing_plane_api.py";
      };

      # Command name -> variables that its wrapper exports. The read API runs
      # git at start to read the registry commit, so its wrapper names git
      # from the same nixpkgs.
      commandEnv = pkgs: {
        syncthing-plane-api = { SYNCTHING_PLANE_GIT = "${pkgs.git}/bin/git"; };
      };

      # One package, four commands. Every script uses the Python standard
      # library only, so the closure is the interpreter, git for the read API
      # and the six files.
      mkTool = pkgs:
        pkgs.runCommand "syncthing-plane"
          {
            meta = {
              description = "Registry-driven control plane for Syncthing";
              license = nixpkgs.lib.licenses.asl20;
              mainProgram = "syncthing-converge";
            };
          } ''
          lib="$out/lib/syncthing-plane"
          mkdir -p "$lib" "$out/bin"
          cp ${packageSrc}/*.py ${packageSrc}/registry.schema.json ${packageSrc}/exporter/*.py "$lib/"
          ${nixpkgs.lib.concatStringsSep "\n" (nixpkgs.lib.mapAttrsToList (name: script: ''
            {
              printf '#!%s\n' ${pkgs.runtimeShell}
              ${nixpkgs.lib.concatStrings (nixpkgs.lib.mapAttrsToList (var: value: ''
                printf 'export %s=%s\n' ${var} ${value}
              '') ((commandEnv pkgs).${name} or { }))}
              printf 'exec %s -B %s "$@"\n' ${pkgs.python3}/bin/python3 "$lib/${script}"
            } > "$out/bin/${name}"
            chmod +x "$out/bin/${name}"
          '') commands)}
        '';

      # The exporter as a container image, for each Linux system: the
      # interpreter, the exporter script and the CA bundle, and no shell.
      # Python names a store bash for `subprocess` with `shell=True`. Some
      # scripts in its closure name that bash in their shebangs. The
      # exporter runs neither, so the image leaves that bash out.
      # dockerTools adds no store path itself (`includeStorePaths = false`).
      # The one layer holds a copy of the closure, less the dropped paths.
      # The layering pipeline of dockerTools can also drop a path, but it
      # needs python-igraph, and at this nixpkgs pin the binary cache does
      # not hold python-igraph for aarch64-linux.
      imageDropped = pkgs: [ "${pkgs.bashNonInteractive}" ];
      imageClosure = pkgs: pkgs.writeClosure [ pkgs.python3 exporterScript pkgs.cacert ];
      imageConfig = pkgs: {
        Entrypoint = [ "${pkgs.python3}/bin/python3" "-I" "-B" "${exporterScript}" ];
        Cmd = [ "--config" "/etc/syncthing-plane/exporter.json" ];
        User = "65534:65534";
        Env = [ "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt" ];
        ExposedPorts."9174/tcp" = { };
        Labels = {
          "org.opencontainers.image.title" = "syncthing-plane-exporter";
          "org.opencontainers.image.description" = "Read-only Prometheus exporter for the Syncthing REST API";
          "org.opencontainers.image.licenses" = "Apache-2.0";
        };
      };
      mkExporterImage = pkgs:
        let
          dropped = pkgs.writeText "syncthing-plane-exporter-dropped" (nixpkgs.lib.concatLines (imageDropped pkgs));
        in
        pkgs.dockerTools.buildLayeredImage {
          name = "syncthing-plane-exporter";
          tag = "latest";
          includeStorePaths = false;
          extraCommands = ''
            mkdir -p nix/store
            grep -v -x -F -f ${dropped} ${imageClosure pkgs} | while read -r path; do
              cp -a "$path" nix/store/
            done
          '';
          config = imageConfig pkgs;
        };
      isLinux = pkgs: pkgs.stdenv.hostPlatform.isLinux;
    in
    {
      # The exporter as a systemd unit. The module takes the script from this
      # flake and the interpreter from the host's nixpkgs.
      nixosModules.exporter = {
        _file = "${self}/nix/exporter-module.nix";
        imports = [ (import ./nix/exporter-module.nix { inherit exporterScript; }) ];
      };

      packages = forAllSystems (pkgs: rec {
        syncthing-plane = mkTool pkgs;
        default = syncthing-plane;
      } // nixpkgs.lib.optionalAttrs (isLinux pkgs) {
        exporter-image = mkExporterImage pkgs;
      });

      apps = forAllSystems (pkgs:
        nixpkgs.lib.mapAttrs
          (name: _: {
            type = "app";
            program = "${self.packages.${pkgs.stdenv.hostPlatform.system}.default}/bin/${name}";
          })
          commands);

      checks = forAllSystems (pkgs: {
        # The whole suite. pkgs.syncthing is on PATH for the real-daemon
        # tests, and ST_REQUIRE_SYNCTHING turns a missing daemon or tool into
        # a failure, not a skip. The read API tests build git checkouts. The
        # exporter's TLS test makes a GUI certificate with openssl. The
        # example tests read YAML, and check the compose file and the
        # Kubernetes manifests against their schemas, offline.
        tests = pkgs.runCommand "syncthing-plane-tests"
          {
            nativeBuildInputs = [
              (pkgs.python3.withPackages (ps: [ ps.pytest ps.pyyaml ]))
              pkgs.syncthing
              pkgs.git
              pkgs.openssl
              pkgs.docker-compose
              pkgs.kubectl-validate
            ];
          } ''
          cp -r ${testSrc} src
          chmod -R u+w src
          cd src
          export HOME="$TMPDIR"
          export ST_REQUIRE_SYNCTHING=1
          pytest -q -p no:cacheprovider
          touch "$out"
        '';

        # The personal-data gate over every file of the repository, not only
        # the files that the suite reads.
        scrub = pkgs.runCommand "syncthing-plane-scrub"
          {
            nativeBuildInputs = [ pkgs.python3 ];
          } ''
          python3 -B ${self}/ci/scrub_gate.py ${self}
          touch "$out"
        '';

        # The NixOS module evaluates: the unit exists, and each assertion
        # fires. Evaluation only; the check builds nothing for Linux.
        module =
          let
            eval = extra: (nixpkgs.lib.nixosSystem {
              system = "x86_64-linux";
              modules = [
                self.nixosModules.exporter
                {
                  boot.loader.grub.device = "nodev";
                  fileSystems."/" = { device = "none"; fsType = "tmpfs"; };
                  system.stateVersion = nixpkgs.lib.trivial.release;
                  services.syncthing-plane-exporter = {
                    enable = true;
                    environmentFile = "/run/secrets/syncthing-plane-exporter.env";
                    targets = [{ name = "nas-a"; site = "site-a"; url = "http://nas-a.example.net:8384"; apiKeyEnv = "ST_KEY_NAS_A"; }];
                  } // extra;
                }
              ];
            }).config;
            failed = extra: map (a: a.message) (builtins.filter (a: !a.assertion) (eval extra).assertions);
            good = eval { };
            execStart = builtins.unsafeDiscardStringContext good.systemd.services.syncthing-plane-exporter.serviceConfig.ExecStart;
            facts = {
              noFailedAssertion = failed { } == [ ];
              execStartNamesTheExporter = nixpkgs.lib.hasInfix "syncthing_exporter.py" execStart && nixpkgs.lib.hasInfix ''"--port" "9174"'' execStart;
              emptyTargetsRefused = builtins.length (failed { targets = [ ]; }) == 1;
              storePathRefused = builtins.length (failed { environmentFile = "${builtins.storeDir}/x-keys.env"; }) == 1;
              repeatedNameRefused = builtins.length (failed {
                targets = map (url: { name = "nas-a"; site = "site-a"; inherit url; apiKeyEnv = "ST_KEY_NAS_A"; })
                  [ "http://nas-a.example.net:8384" "http://nas-b.example.net:8384" ];
              }) == 1;
              caFileWithHttpsAccepted = failed {
                targets = [{ name = "nas-b"; site = "site-a"; url = "https://nas-b.example.net:8384"; apiKeyEnv = "ST_KEY_NAS_B"; caFile = "/etc/syncthing-plane/nas-b-gui.pem"; }];
              } == [ ];
              caFileWithHttpRefused = builtins.length (failed {
                targets = [{ name = "nas-a"; site = "site-a"; url = "http://nas-a.example.net:8384"; apiKeyEnv = "ST_KEY_NAS_A"; caFile = "/etc/syncthing-plane/nas-a-gui.pem"; }];
              }) == 1;
            };
            wrong = builtins.attrNames (nixpkgs.lib.filterAttrs (_: ok: !ok) facts);
          in
          assert nixpkgs.lib.assertMsg (wrong == [ ]) "exporter module check failed: ${toString wrong}";
          pkgs.runCommand "syncthing-plane-module" { } ''touch "$out"'';

        # The packaged commands start and load the schema from the store.
        package = pkgs.runCommand "syncthing-plane-package"
          {
            nativeBuildInputs = [ self.packages.${pkgs.stdenv.hostPlatform.system}.default ];
          } ''
          st-registry --help > /dev/null
          syncthing-converge --help > /dev/null
          syncthing-plane-exporter --help > /dev/null
          syncthing-plane-api --help > /dev/null
          # The read API wrapper names a git that runs.
          git="$(sed -n 's/^export SYNCTHING_PLANE_GIT=//p' "$(command -v syncthing-plane-api)")"
          "$git" --version > /dev/null
          touch "$out"
        '';
      } // nixpkgs.lib.optionalAttrs (isLinux pkgs) {
        # The image builds, and nix/image_check.py checks it:
        # - its config is the declared config;
        # - its layers hold the closure less the dropped paths, and no shell.
        image = pkgs.runCommand "syncthing-plane-image"
          {
            nativeBuildInputs = [ pkgs.python3 ];
          } ''
          python3 -I -B ${./nix/image_check.py} ${self.packages.${pkgs.stdenv.hostPlatform.system}.exporter-image} \
            --config ${pkgs.writeText "syncthing-plane-exporter-config.json" (builtins.toJSON (imageConfig pkgs))} \
            --closure ${imageClosure pkgs} \
            ${nixpkgs.lib.concatMapStringsSep " " (path: "--dropped ${path}") (imageDropped pkgs)}
          touch "$out"
        '';
      });
    };
}
