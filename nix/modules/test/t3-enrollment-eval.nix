{pkgs}: let
  inherit (pkgs) lib;

  self = {
    packages.${pkgs.stdenv.hostPlatform.system}.provenance-t3-enroll = pkgs.hello;
  };

  peer = {
    environmentId = "env_atlas";
    access = "approval-required";
    urls = ["https://atlas.example.ts.net"];
    pairingCodeFile = "/run/credentials/provenance-t3-enroll.service/atlas-code";
    desktop = {
      bearer = {
        httpBaseUrl = "https://atlas.example.ts.net/";
        wsBaseUrl = "wss://atlas.example.ts.net/";
        credentialFile = "/run/credentials/provenance-t3-enroll.service/atlas-token";
      };
      ssh = {
        alias = "atlas";
        hostname = "atlas.example";
        username = "alice";
        port = 22;
        credentialFile = "/run/credentials/provenance-t3-enroll.service/atlas-ssh-token";
      };
    };
  };

  base = overrides:
    (lib.evalModules {
      specialArgs = {inherit pkgs;};
      modules = [
        (import ../adapter/t3-enrollment.nix {inherit self;})
        ({lib, ...}: {
          options = {
            assertions = lib.mkOption {
              type = lib.types.listOf lib.types.attrs;
              default = [];
            };
            users.users = lib.mkOption {
              type = lib.types.attrsOf lib.types.attrs;
              default = {};
            };
            environment.systemPackages = lib.mkOption {
              type = lib.types.listOf lib.types.package;
              default = [];
            };
          };
          config = {
            users.users.alice = {isNormalUser = true;};
            services.nix-provenance.t3Enrollment = {
              enable = true;
              user = "alice";
              baseDir = "/var/lib/t3-enroll";
              t3 = "/run/current-system/sw/bin/t3";
              desktop = "/run/current-system/sw/bin/t3-code";
              peers = [peer];
            };
          };
        })
        overrides
      ];
    }).config;

  ownerPeer = {
    environmentId = "env_atlas";
    access = "approval-required";
    urls = ["https://atlas.example.ts.net"];
    owner = {
      host = "atlas";
      t3 = "/run/current-system/sw/bin/t3";
      baseDir = "/var/lib/t3-owner";
    };
    desktop = {
      bearer = {
        httpBaseUrl = "https://atlas.example.ts.net/";
        wsBaseUrl = "wss://atlas.example.ts.net/";
      };
    };
  };

  enabled = base {};
  valid = config: lib.all (assertion: assertion.assertion) config.assertions;
  bad = base ({lib, ...}: {
    services.nix-provenance.t3Enrollment.peers = lib.mkForce [
      (peer
        // {
          pairingCodeFile = "/nix/store/not-a-secret";
        })
    ];
  });
  badUsername = base ({lib, ...}: {
    services.nix-provenance.t3Enrollment.peers = lib.mkForce [
      (peer
        // {
          desktop =
            peer.desktop
            // {
              ssh = peer.desktop.ssh // {username = "mallory";};
            };
        })
    ];
  });
  ownerEnabled = base ({lib, ...}: {
    services.nix-provenance.t3Enrollment.peers = lib.mkForce [ownerPeer];
  });
  badBase = base ({lib, ...}: {
    services.nix-provenance.t3Enrollment.baseDir = lib.mkForce "/nix/store/t3-state";
  });
  badOwnerT3 = base ({lib, ...}: {
    services.nix-provenance.t3Enrollment.peers = lib.mkForce [
      (ownerPeer
        // {
          owner = ownerPeer.owner // {t3 = "relative/t3";};
        })
    ];
  });
  badOwnerBase = base ({lib, ...}: {
    services.nix-provenance.t3Enrollment.peers = lib.mkForce [
      (ownerPeer
        // {
          owner = ownerPeer.owner // {baseDir = "/nix/store/t3-owner";};
        })
    ];
  });
  badTrailingBase = base ({lib, ...}: {
    services.nix-provenance.t3Enrollment.baseDir = lib.mkForce "/var/lib/t3-enroll/.";
  });
  badTrailingOwner = base ({lib, ...}: {
    services.nix-provenance.t3Enrollment.peers = lib.mkForce [
      (ownerPeer
        // {
          owner = ownerPeer.owner // {baseDir = "/var/lib/t3-owner/..";};
        })
    ];
  });
  bracketBase = base ({lib, ...}: {
    services.nix-provenance.t3Enrollment.baseDir = lib.mkForce "/var/lib/T3 [work]";
  });
  bracketCredFile = base ({lib, ...}: {
    services.nix-provenance.t3Enrollment.peers = lib.mkForce [
      (peer
        // {
          pairingCodeFile = "/run/t3/T3 [work]/pairing-code";
          desktop =
            peer.desktop
            // {
              bearer = peer.desktop.bearer // {credentialFile = "/run/t3/T3 [work]/bearer-token";};
              ssh = peer.desktop.ssh // {credentialFile = "/run/t3/T3 [work]/ssh-token";};
            };
        })
    ];
  });
  badCredentialUrl = base ({lib, ...}: {
    services.nix-provenance.t3Enrollment.peers = lib.mkForce [
      (peer
        // {
          urls = ["https://user:secret@atlas.example.ts.net"];
        })
    ];
  });
  badContextualBearerUrl = base ({lib, ...}: {
    services.nix-provenance.t3Enrollment.peers = lib.mkForce [
      (peer
        // {
          desktop =
            peer.desktop
            // {
              bearer =
                peer.desktop.bearer
                // {
                  httpBaseUrl = builtins.substring 0 0 "${./t3-enrollment-eval.nix}" + "https://atlas.example.ts.net/";
                };
            };
        })
    ];
  });
  badContextualEnvId = base ({lib, ...}: {
    services.nix-provenance.t3Enrollment.peers = lib.mkForce [
      (peer
        // {
          environmentId = builtins.substring 0 0 "${./t3-enrollment-eval.nix}" + "env_atlas";
        })
    ];
  });
  badOwnerHost = base ({lib, ...}: {
    services.nix-provenance.t3Enrollment.peers = lib.mkForce [
      (ownerPeer
        // {
          owner = ownerPeer.owner // {host = "atlas office";};
        })
    ];
  });
  badMismatchedWsUrl = base ({lib, ...}: {
    services.nix-provenance.t3Enrollment.peers = lib.mkForce [
      (peer
        // {
          desktop =
            peer.desktop
            // {
              bearer = peer.desktop.bearer // {wsBaseUrl = "wss://other.example.ts.net/";};
            };
        })
    ];
  });
  badUndeclaredBearerOrigin = base ({lib, ...}: {
    services.nix-provenance.t3Enrollment.peers = lib.mkForce [
      (peer
        // {
          urls = ["https://one.example/"];
          desktop =
            peer.desktop
            // {
              bearer =
                peer.desktop.bearer
                // {
                  httpBaseUrl = "https://two.example/";
                  wsBaseUrl = "wss://two.example/";
                };
            };
        })
    ];
  });
  badPlainHttpOrigin = base ({lib, ...}: {
    services.nix-provenance.t3Enrollment.peers = lib.mkForce [
      (peer
        // {
          urls = ["http://one.example/"];
          desktop =
            peer.desktop
            // {
              bearer =
                peer.desktop.bearer
                // {
                  httpBaseUrl = "http://one.example/";
                  wsBaseUrl = "ws://one.example/";
                };
            };
        })
    ];
  });
  zeroPort = base ({lib, ...}: {
    services.nix-provenance.t3Enrollment.peers = lib.mkForce [
      (peer
        // {
          desktop =
            peer.desktop
            // {
              ssh = peer.desktop.ssh // {port = 0;};
            };
        })
    ];
  });
in
  assert valid enabled;
  assert valid bracketBase;
  assert builtins.toJSON bracketBase.services.nix-provenance.t3Enrollment.manifest != "";
  assert valid bracketCredFile;
  assert builtins.toJSON bracketCredFile.services.nix-provenance.t3Enrollment.manifest != "";
  assert !(valid bad);
  assert !(valid badUsername);
  assert valid ownerEnabled;
  assert !(valid badBase) && !(valid badOwnerT3) && !(valid badOwnerBase) && !(valid badOwnerHost);
  assert !(valid badTrailingBase) && !(valid badTrailingOwner);
  assert !(valid badCredentialUrl) && !(valid badContextualBearerUrl) && !(valid badContextualEnvId) && !(valid badMismatchedWsUrl);
  assert !(valid badUndeclaredBearerOrigin) && !(valid badPlainHttpOrigin);
  assert !(builtins.tryEval (builtins.deepSeq zeroPort.services.nix-provenance.t3Enrollment.peers true)).success;
  assert !(builtins.tryEval (builtins.deepSeq badOwnerHost.services.nix-provenance.t3Enrollment.manifestFile.drvPath true)).success;
  assert !(builtins.tryEval (builtins.deepSeq badMismatchedWsUrl.services.nix-provenance.t3Enrollment.manifestFile.drvPath true)).success;
  assert !(builtins.tryEval (builtins.deepSeq badUndeclaredBearerOrigin.services.nix-provenance.t3Enrollment.manifestFile.drvPath true)).success;
  assert !(builtins.tryEval (builtins.deepSeq badPlainHttpOrigin.services.nix-provenance.t3Enrollment.manifestFile.drvPath true)).success;
  assert !(builtins.tryEval (builtins.deepSeq badCredentialUrl.services.nix-provenance.t3Enrollment.manifestFile.drvPath true)).success;
  assert !(builtins.tryEval (builtins.deepSeq badContextualBearerUrl.services.nix-provenance.t3Enrollment.manifestFile.drvPath true)).success;
  assert !(builtins.tryEval (builtins.deepSeq badContextualEnvId.services.nix-provenance.t3Enrollment.manifestFile.drvPath true)).success;
  assert builtins.elem enabled.services.nix-provenance.t3Enrollment.package enabled.environment.systemPackages;
  assert enabled.services.nix-provenance.t3Enrollment.manifest.user == "alice";
  assert enabled.services.nix-provenance.t3Enrollment.manifest.baseDir == "/var/lib/t3-enroll";
  assert builtins.length enabled.services.nix-provenance.t3Enrollment.manifest.peers == 1;
  assert builtins.length ownerEnabled.services.nix-provenance.t3Enrollment.manifest.peers == 1; {
    pass = true;
    manifest = builtins.toJSON enabled.services.nix-provenance.t3Enrollment.manifest;
    ownerManifest = builtins.toJSON ownerEnabled.services.nix-provenance.t3Enrollment.manifest;
    manifestFile = enabled.services.nix-provenance.t3Enrollment.manifestFile;
  }
