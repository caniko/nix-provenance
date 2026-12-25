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
    lib.head configured.home.packages
