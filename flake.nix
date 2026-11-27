{
  description =
    "syncthing-plane: a registry-driven control plane for Syncthing (st-registry, syncthing-converge).";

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

      # The tool is three modules and one schema. Each script imports
      # registry_model from its own directory, and registry_model reads the
      # schema from beside itself, so the four files stay in one directory.
      toolFiles = fs.unions [
        ./registry_model.py
        ./st_registry.py
        ./syncthing_converge.py
        ./registry.schema.json
      ];
      toolSrc = fs.toSource { root = ./.; fileset = toolFiles; };
      # The tests read the example registry, so it is part of the test source.
      testSrc = fs.toSource { root = ./.; fileset = fs.unions [ toolFiles ./tests ./ci ./examples ]; };

      # Command name -> script.
      commands = {
        st-registry = "st_registry.py";
        syncthing-converge = "syncthing_converge.py";
      };

      # One package, both commands. The tool uses the Python standard library
      # only, so the closure is the interpreter and the four files.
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
          cp ${toolSrc}/*.py ${toolSrc}/registry.schema.json "$lib/"
          ${nixpkgs.lib.concatStringsSep "\n" (nixpkgs.lib.mapAttrsToList (name: script: ''
            printf '#!%s\nexec %s -B %s "$@"\n' \
              ${pkgs.runtimeShell} ${pkgs.python3}/bin/python3 "$lib/${script}" > "$out/bin/${name}"
            chmod +x "$out/bin/${name}"
          '') commands)}
        '';
    in
    {
      packages = forAllSystems (pkgs: rec {
        syncthing-plane = mkTool pkgs;
        default = syncthing-plane;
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
        # failure, not a skip.
        tests = pkgs.runCommand "syncthing-plane-tests"
          {
            nativeBuildInputs = [ (pkgs.python3.withPackages (ps: [ ps.pytest ])) pkgs.syncthing ];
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

        # The packaged commands start and load the schema from the store.
        package = pkgs.runCommand "syncthing-plane-package"
          {
            nativeBuildInputs = [ self.packages.${pkgs.stdenv.hostPlatform.system}.default ];
          } ''
          st-registry --help > /dev/null
          syncthing-converge --help > /dev/null
          touch "$out"
        '';
      });
    };
}
