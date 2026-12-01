{
  lib,
  self,
  ...
}: {
  imports = [self.nixosModules.postizProvision];

  # Stub parent options because services.postiz is supplied by the consumer host.
  options.services.postiz = {
    enable = lib.mkEnableOption "Postiz";
    host = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1";
    };
    backendPort = lib.mkOption {
      type = lib.types.port;
      default = 4247;
    };
    database.name = lib.mkOption {
      type = lib.types.str;
      default = "postiz";
    };
  };

  config = {
    services.postgresql.enable = true;
    services.postiz = {
      enable = true;
      provision = {
        enable = true;
        notifyUnits = ["fleetix-hub.service"];
        tokens.fleetix-hub = {
          owner = "fleetix-hub";
          group = "fleetix-hub";
          mode = "0400";
        };
      };
    };

    system.stateVersion = lib.mkDefault "25.11";
  };
}
