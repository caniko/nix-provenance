{
  config,
  lib,
  pkgs,
  self,
  ...
}: let
  relay = "[relay.example.test]:587";
  marker = pkgs.writeText "relay-rotation-marker" "rotation";
  postfix = config.systemd.services.postfix;
  settings = config.services.postfix.settings.main;
  render = lib.findFirst (path: lib.hasSuffix "postfix-relay-map" (toString path)) null postfix.serviceConfig.ExecStartPre;
  postmap = lib.getExe' config.services.postfix.package "postmap";
  reject = option: value: let
    evaluated =
      (self.inputs.nixpkgs.lib.nixosSystem {
        inherit pkgs;
        modules = [
          self.nixosModules.mailserverRelay
          {nix-provenance.mailserver-relay.${option} = value;}
        ];
      }).config.nix-provenance.mailserver-relay.${
        option
      };
  in
    !(builtins.tryEval evaluated).success;
in {
  imports = [self.nixosModules.mailserverRelay];
  system.stateVersion = "26.05";
  services.postfix = {
    enable = true;
    settings.main.smtp_tls_policy_maps = ["texthash:/etc/postfix/downstream-policy"];
  };
  nix-provenance.mailserver-relay = {
    enable = true;
    relayHost = relay;
    username = "fixture";
    passwordFile = "/run/agenix/relay-password";
    restartTriggers = [marker];
    dovecotRestartTriggers = [marker];
  };
  system.build.mailserverRelayEval =
    assert builtins.all (a: a.assertion || !(lib.hasPrefix "nix-provenance.mailserver-relay" a.message)) config.assertions;
    assert builtins.all (reject "tlsPolicy") ["none" "may" "encrypt" "verify"];
    assert builtins.all (reject "relayHost") [
      "${relay},[other.example.test]:587"
      "${relay} [other.example.test]:587"
      "${relay}\n[other.example.test]:587"
    ];
    assert settings.relayhost == [relay] && settings.smtp_sasl_auth_enable;
    assert settings.smtp_sasl_password_maps == ["hash:/run/postfix/relay-sasl"];
    assert settings.smtp_sasl_tls_security_options == ["noanonymous"];
    assert lib.hasSuffix "postfix-relay-tls-policy" (builtins.head settings.smtp_tls_policy_maps);
    assert lib.last settings.smtp_tls_policy_maps == "texthash:/etc/postfix/downstream-policy";
    assert builtins.elem marker postfix.restartTriggers;
    assert config.systemd.services.dovecot.restartTriggers == [marker];
    assert postfix.serviceConfig.LoadCredential == ["relay-password:/run/agenix/relay-password"];
    assert postfix.serviceConfig.RuntimeDirectory == "postfix";
    assert render != null;
      pkgs.runCommand "mailserver-relay-eval" {nativeBuildInputs = [pkgs.fakeroot];} ''
        mkdir credentials config maps
        export CREDENTIALS_DIRECTORY="$PWD/credentials" MAIL_CONFIG="$PWD/config"
        # The build sandbox has no Postfix service accounts.
        cat > passwd <<'EOF'
        root:x:0:0:root:/root:/bin/false
        postfix:x:123:123:Postfix:/var/empty:/bin/false
        nobody:x:65534:65534:nobody:/var/empty:/bin/false
        EOF
        cat > group <<'EOF'
        root:x:0:
        postfix:x:123:
        postdrop:x:124:
        nogroup:x:65534:
        EOF
        export NSS_WRAPPER_PASSWD="$PWD/passwd" NSS_WRAPPER_GROUP="$PWD/group"
        export LD_PRELOAD="${pkgs.nss_wrapper}/lib/libnss_wrapper.so"
        touch config/main.cf
        map="$PWD/maps/relay-sasl"
        printf '%s' ' secret:with space' > credentials/relay-password
        printf '%s' 'previous plaintext' > "$map"
        fakeroot -- bash -euc '
          "$1" "$2"
          test "$(stat -c "%a %u %g" "$2.db")" = "600 123 123"
        ' -- ${render} "$map"
        test "$(printf '%s\n' maps/*)" = maps/relay-sasl.db
        ${postmap} -q '${relay}' "hash:$map" > actual
        printf '%s\n' 'fixture: secret:with space' > expected
        cmp expected actual
        printf 'secret-with-lf\n' > credentials/relay-password
        fakeroot -- ${render} "$map"
        ${postmap} -q '${relay}' "hash:$map" > actual
        printf '%s\n' 'fixture:secret-with-lf' > expected
        cmp expected actual
        for input in "" '\n' 'p\n\n' 'p\nsecond' 'p\r' 'p\0w' 'p '; do
          printf '%b' "$input" > credentials/relay-password
          if ${render} "$map"; then
            echo 'Invalid relay password was accepted' >&2
            exit 1
          fi
          test "$(printf '%s\n' maps/*)" = maps/relay-sasl.db
        done
        touch "$out"
      '';
}
