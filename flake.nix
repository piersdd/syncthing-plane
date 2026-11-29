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

      # The tests read the tool, the exporter, the dashboard, the scrub gate
      # and the example registry.
      testSrc = fs.toSource { root = ./.; fileset = fs.unions [ toolFiles ./exporter ./dashboards ./tests ./ci ./examples ]; };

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

      # The exporter as a container image, for each Linux system. It holds
      # the interpreter, the CA bundle and the exporter script: no shell and
      # no PATH. Python's `subprocess` names a store bash for `shell=True`, so
      # that bash is in the closure of the interpreter. The exporter starts no
      # subprocess, so the image leaves that bash out. dockerTools adds no
      # store path itself (`includeStorePaths = false`): the one layer holds a
      # copy of the closure, less the dropped paths. The layering pipeline of
      # dockerTools could drop a path too, but it needs python-igraph, which
      # the binary cache does not hold for every Linux system. The `image`
      # check reads what the image holds.
      imageDropped = pkgs: [ "${pkgs.bashNonInteractive}" ];
      imageEntrypoint = pkgs: [ "${pkgs.python3}/bin/python3" "-I" "-B" "${exporterScript}" ];
      imageCaBundle = pkgs: "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
      mkExporterImage = pkgs:
        let
          closure = pkgs.writeClosure [ pkgs.python3 exporterScript pkgs.cacert ];
          dropped = pkgs.writeText "syncthing-plane-exporter-dropped" (nixpkgs.lib.concatLines (imageDropped pkgs));
        in
        pkgs.dockerTools.buildLayeredImage {
          name = "syncthing-plane-exporter";
          tag = "latest";
          includeStorePaths = false;
          extraCommands = ''
            mkdir -p nix/store
            grep -v -x -F -f ${dropped} ${closure} | while read -r path; do
              cp -a "$path" nix/store/
            done
          '';
          config = {
            Entrypoint = imageEntrypoint pkgs;
            Cmd = [ "--config" "/etc/syncthing-plane/exporter.json" ];
            User = "65534:65534";
            Env = [ "SSL_CERT_FILE=${imageCaBundle pkgs}" ];
            ExposedPorts."9174/tcp" = { };
            Labels = {
              "org.opencontainers.image.title" = "syncthing-plane-exporter";
              "org.opencontainers.image.description" = "Read-only Prometheus exporter for the Syncthing REST API";
              "org.opencontainers.image.licenses" = "Apache-2.0";
            };
          };
        };
      linux = pkgs: pkgs.stdenv.hostPlatform.isLinux;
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
      } // nixpkgs.lib.optionalAttrs (linux pkgs) {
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
        # tests, and ST_REQUIRE_SYNCTHING turns a missing daemon into a
        # failure, not a skip. The read API tests build git checkouts.
        tests = pkgs.runCommand "syncthing-plane-tests"
          {
            nativeBuildInputs = [ (pkgs.python3.withPackages (ps: [ ps.pytest ])) pkgs.syncthing pkgs.git ];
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
      } // nixpkgs.lib.optionalAttrs (linux pkgs) {
        # The image config, and no shell or dropped path in any layer.
        image = pkgs.runCommand "syncthing-plane-image"
          {
            nativeBuildInputs = [ pkgs.python3 ];
          } ''
          python3 -I -B ${./nix/image_check.py} ${self.packages.${pkgs.stdenv.hostPlatform.system}.exporter-image} \
            --python ${builtins.elemAt (imageEntrypoint pkgs) 0} \
            --script ${exporterScript} \
            --cacert ${imageCaBundle pkgs} \
            ${nixpkgs.lib.concatMapStringsSep " " (path: "--removed ${path}") (imageDropped pkgs)}
          touch "$out"
        '';
      });
    };
}
