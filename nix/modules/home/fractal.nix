{
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.nix-provenance.fractal;
  label = "[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?";
  domain = lib.types.addCheck (lib.types.strMatching "${label}([.]${label})*") (s: builtins.stringLength s <= 253);
in {
  options.nix-provenance.fractal = {
    enable = lib.mkEnableOption "Fractal with named Matrix homeservers";
    package = lib.mkPackageOption pkgs "fractal" {};
    homeservers = lib.mkOption {
      type = lib.types.attrsOf domain;
      default = {};
      example = {Element = "matrix.org";};
      description = "Login choices by display name. Values are public DNS names for Matrix discovery, not URLs or account IDs.";
    };
  };

  config = lib.mkIf cfg.enable {
    # Keep the application and its D-Bus service together. Only the public
    # choices vary by user; the same build can serve every desktop.
    home.packages = [
      (
        if cfg.homeservers == {}
        then cfg.package
        else
          cfg.package.overrideAttrs (old: {
            patches = (old.patches or []) ++ [./fractal-homeservers.patch];
          })
      )
    ];
    xdg.configFile."fractal/homeservers.json" = lib.mkIf (cfg.homeservers != {}) {
      text = builtins.toJSON cfg.homeservers;
    };
  };
}
