{
  pkgs,
  self,
}: let
  inherit (pkgs) lib;
  evaluate = settings:
    (lib.evalModules {
      specialArgs = {inherit pkgs;};
      modules = [
        {
          options.home.packages = lib.mkOption {
            type = lib.types.listOf lib.types.package;
            default = [];
          };
          options.xdg.configFile = lib.mkOption {
            type = lib.types.attrsOf (lib.types.submodule {
              options.text = lib.mkOption {type = lib.types.str;};
            });
            default = {};
          };
        }
        self.homeModules.fractal
        {nix-provenance.fractal = settings;}
      ];
    }).config;
  disabled = evaluate {homeservers.Public = "matrix.org";};
  manual = evaluate {enable = true;};
  homeservers = {
    Element = "matrix.org";
    "Work & friends" = "chat.example.org";
  };
  configured = evaluate {
    enable = true;
    inherit homeservers;
  };
  client = lib.head configured.home.packages;
  invalid = value:
    !(builtins.tryEval
      (evaluate {
        enable = true;
        homeservers.Work = value;
      }).xdg.configFile."fractal/homeservers.json".text).success;
in
  assert disabled.home.packages == [] && disabled.xdg.configFile == {};
  assert manual.home.packages == [pkgs.fractal] && manual.xdg.configFile == {};
  assert builtins.fromJSON configured.xdg.configFile."fractal/homeservers.json".text == homeservers;
  assert builtins.all invalid ["" "https://example.org" "a..b" "@me:example.org" "-chat.org" "chat.org/path"];
  assert builtins.elem ../home/fractal-homeservers.patch client.patches;
  # Check patch compatibility here. The Nix build matrix compiles the
  # exact client separately from the workspace's flake checks.
    pkgs.stdenvNoCC.mkDerivation {
      name = "fractal-home-eval";
      inherit (client) src patches;
      phases = ["unpackPhase" "patchPhase" "installPhase"];
      installPhase = "touch $out";
      passthru = {inherit client;};
    }
