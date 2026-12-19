{
  pkgs,
  self,
}: let
  inherit (pkgs) lib;
  evaluate = settings:
    (lib.evalModules {
      specialArgs = {inherit pkgs;};
      modules = [
        ({lib, ...}: {
          options = {
            home.packages = lib.mkOption {
              type = lib.types.listOf lib.types.package;
              default = [];
            };
            systemd.user.services = lib.mkOption {
              type = lib.types.attrsOf lib.types.anything;
              default = {};
            };
            assertions = lib.mkOption {
              type = lib.types.listOf lib.types.anything;
              default = [];
            };
          };
        })
        self.homeModules.deltachat
        {nix-provenance.deltachat = settings;}
      ];
    }).config;
  compatibleRpc = pkgs.deltachat-rpc-server.overrideAttrs (_: {version = "2.69.0";});
  compatibleDesktop = pkgs.deltachat-desktop.overrideAttrs (_: {version = "2.69.1";});
  incompatibleRpc = pkgs.deltachat-rpc-server.overrideAttrs (_: {version = "2.68.0";});
  incompatibleDesktop = pkgs.deltachat-desktop.overrideAttrs (_: {version = "2.68.0";});
  login = {
    enable = true;
    rpcServerPackage = compatibleRpc;
    accountFile = "\${XDG_RUNTIME_DIR}/agenix/mailbox.age";
    identityPaths = ["/home/user with spaces/.ssh/100%-fixture"];
    credentialUnits = ["agenix.service"];
    smtp = {
      host = "mail.example.test";
      port = 587;
      security = "starttls";
    };
  };
  enabled = evaluate {inherit login;};
  autostart = evaluate {
    inherit login;
    client = {
      enable = true;
      autostart = true;
      package = compatibleDesktop;
    };
  };
  disabled = evaluate {};
  clientOnly = evaluate {client.enable = true;};
  rejected = prefix: settings:
    lib.any (entry: !entry.assertion && lib.hasPrefix prefix entry.message) (evaluate settings).assertions;
  invalidIdentity = path:
    rejected "Delta Chat login requires a .age" {login = login // {identityPaths = [path];};};
  storePath = "${pkgs.writeText "not-an-identity" ""}";
  service = enabled.systemd.user.services.deltachat-auth;
  customRetry =
    (evaluate {
      login =
        login
        // {
          retryAttempts = 2;
          retryDelaySeconds = 7;
        };
    }).systemd.user.services.deltachat-auth;
in
  assert builtins.all (entry: entry.assertion) enabled.assertions;
  assert rejected "Delta Chat login requires a .age" {login.enable = true;};
  assert builtins.hasContext storePath && invalidIdentity storePath;
  assert invalidIdentity (builtins.unsafeDiscardStringContext storePath);
  assert invalidIdentity "/nix/../nix/store/not-an-identity";
  assert rejected "Delta Chat login requires login.rpcServerPackage" {login = login // {rpcServerPackage = incompatibleRpc;};};
  assert rejected "Delta Chat client.package" {
    inherit login;
    client = {
      enable = true;
      package = incompatibleDesktop;
    };
  };
  assert builtins.all (entry: entry.assertion) autostart.assertions;
  assert builtins.elem "deltachat-auth.service" autostart.systemd.user.services.deltachat-desktop.Unit.After;
  assert autostart.systemd.user.services.deltachat-desktop.Unit.Requires == ["deltachat-auth.service"];
  assert disabled.home.packages == [] && disabled.systemd.user.services == {};
  assert clientOnly.home.packages == [pkgs.deltachat-desktop] && clientOnly.systemd.user.services == {};
  assert enabled.home.packages == [];
  assert service.Service.LoadCredential == ["account.age:%t/agenix/mailbox.age"];
  assert lib.hasInfix "--identity \"/home/user with spaces/.ssh/100%%-fixture\"" service.Service.ExecStart;
  assert lib.hasInfix "--smtp-port 587 --smtp-security starttls" service.Service.ExecStart;
  assert lib.hasInfix "--encrypted-file %d/account.age" service.Service.ExecStart;
  assert lib.hasInfix "--retry-attempts 3 --retry-delay-seconds 5" service.Service.ExecStart;
  assert lib.hasInfix "--retry-attempts 2 --retry-delay-seconds 7" customRetry.Service.ExecStart;
  assert !(lib.hasInfix "--accounts-dir" service.Service.ExecStart || lib.hasInfix "--imap-" service.Service.ExecStart);
  assert service.Unit.After == ["graphical-session-pre.target" "agenix.service"];
  assert service.Unit.Requires == ["agenix.service"];
  assert service.Unit.PartOf == service.Install.WantedBy && service.Install.WantedBy == ["graphical-session.target"];
  assert service.Service.Type == "oneshot" && service.Service.RemainAfterExit && service.Service.TimeoutStartSec == 60;
  assert service.Service.LimitCORE == 0 && service.Service.UMask == "0077";
    pkgs.runCommand "deltachat-home-eval" {} "touch $out"
