{pkgs}: let
  inherit (pkgs) lib;

  fakeEnroll = pkgs.writeShellScriptBin "provenance-t3-enroll" ''
    printf '%s\n' "$PROVENANCE_T3_ENROLL_MANIFEST"
  '';

  self = {
    packages.${pkgs.stdenv.hostPlatform.system}.provenance-t3-enroll = fakeEnroll;
  };

  eval = overrides:
    (lib.evalModules {
      specialArgs = {inherit pkgs;};
      modules = [
        (import ../home/t3-enrollment.nix {inherit self;})
        ({lib, ...}: {
          options = {
            assertions = lib.mkOption {
              type = lib.types.listOf lib.types.attrs;
              default = [];
            };
            home.username = lib.mkOption {
              type = lib.types.str;
              default = "alice";
            };
            home.packages = lib.mkOption {
              type = lib.types.listOf lib.types.package;
              default = [];
            };
          };
          config.nix-provenance.t3Enrollment = {
            enable = true;
            baseDir = "/home/alice/.local/share/m3code-native";
            t3 = "/etc/profiles/per-user/alice/bin/m3";
            wrapperName = "m3-enroll";
            peers = [
              {
                access = "approval-required";
                urls = [
                  "https://m3-atlas-alice.lan.example"
                  "https://m3-atlas-alice.vpn.example"
                ];
                owner = {
                  host = "atlas";
                  t3 = "/etc/profiles/per-user/alice/bin/m3";
                  baseDir = "/home/alice/.local/share/m3code-native";
                };
              }
            ];
          };
        })
        overrides
      ];
    }).config;

  valid = eval {};
  coexisting = eval {
    nix-provenance.t3Enrollments.canicode = {
      baseDir = "/home/alice/.local/share/canicode";
      t3 = "/etc/profiles/per-user/alice/bin/canicode";
      wrapperName = "c2-enroll";
      peers = [
        {
          access = "approval-required";
          urls = [
            "https://c2-atlas-alice.lan.example"
            "https://c2-atlas-alice.vpn.example"
          ];
          owner = {
            host = "atlas";
            t3 = "/etc/profiles/per-user/alice/bin/canicode";
            baseDir = "/home/alice/.local/share/canicode";
          };
        }
      ];
    };
  };
  duplicateWrapper = eval {
    nix-provenance.t3Enrollments.canicode = {
      baseDir = "/home/alice/.local/share/canicode";
      t3 = "/etc/profiles/per-user/alice/bin/canicode";
      wrapperName = "m3-enroll";
      peers = [
        {
          access = "approval-required";
          urls = ["https://c2-atlas-alice.lan.example"];
          owner = {
            host = "atlas";
            t3 = "/etc/profiles/per-user/alice/bin/canicode";
            baseDir = "/home/alice/.local/share/canicode";
          };
        }
      ];
    };
  };
  failed = cfg: builtins.filter (a: !a.assertion) cfg.assertions;
  wrongUser = eval {nix-provenance.t3Enrollment.user = lib.mkForce "bob";};
  badWrapper = eval {nix-provenance.t3Enrollment.wrapperName = lib.mkForce "../evil";};
  disabled = eval {nix-provenance.t3Enrollment.enable = lib.mkForce false;};

  wrapperPkg = builtins.elemAt valid.home.packages 1;
  coexistM3Wrapper = builtins.elemAt coexisting.home.packages 1;
  coexistC2Wrapper = builtins.elemAt coexisting.home.packages 2;
in
  assert failed valid == [];
  assert builtins.length valid.home.packages == 2;
  assert failed coexisting == [];
  assert builtins.length coexisting.home.packages == 3;
  assert failed duplicateWrapper != [];
  assert failed wrongUser != [];
  assert failed badWrapper != [];
  assert disabled.home.packages == [];
    pkgs.runCommand "t3-enrollment-home-module-eval" {} ''
      test -f ${valid.nix-provenance.t3Enrollment.manifestFile}
      test -x ${wrapperPkg}/bin/m3-enroll
      got="$(${wrapperPkg}/bin/m3-enroll)"
      test "$got" = "${valid.nix-provenance.t3Enrollment.manifestFile}"
      grep -Fq 'https://m3-atlas-alice.lan.example' ${valid.nix-provenance.t3Enrollment.manifestFile}
      grep -Fq 'https://m3-atlas-alice.vpn.example' ${valid.nix-provenance.t3Enrollment.manifestFile}

      test -f ${coexisting.nix-provenance.t3Enrollments.canicode.manifestFile}
      test -x ${coexistM3Wrapper}/bin/m3-enroll
      test -x ${coexistC2Wrapper}/bin/c2-enroll
      test "$(${coexistM3Wrapper}/bin/m3-enroll)" = "${coexisting.nix-provenance.t3Enrollment.manifestFile}"
      test "$(${coexistC2Wrapper}/bin/c2-enroll)" = "${coexisting.nix-provenance.t3Enrollments.canicode.manifestFile}"
      grep -Fq 'https://c2-atlas-alice.lan.example' ${coexisting.nix-provenance.t3Enrollments.canicode.manifestFile}
      grep -Fq 'https://c2-atlas-alice.vpn.example' ${coexisting.nix-provenance.t3Enrollments.canicode.manifestFile}
      touch $out
    ''
