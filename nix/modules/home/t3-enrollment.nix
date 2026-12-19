{self}: {
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.nix-provenance.t3Enrollment;
  namedCfgs = config.nix-provenance.t3Enrollments;
  oauthLib = (self.lib or {}).oauth or (import ../../lib/oauth.nix {inherit lib;});

  # Secret files stay in private runtime storage. Paths may be declared here;
  # their contents never enter the Nix store or this manifest.
  privatePath = oauthLib.isT3PrivateFilePath;
  absolutePath = oauthLib.isAbsolutePath;
  runtimeDirPath = oauthLib.isRuntimeDirectoryPath;
  commandPath = oauthLib.isCommandPath;
  credentialSafeOrigin = oauthLib.isCredentialSafeT3Origin;
  canonicalOrigin = oauthLib.canonicalT3HttpOrigin;
  matchingBearerUrls = oauthLib.isMatchingT3BearerUrls;
  isWrapperName = value:
    lib.isString value
    && !(builtins.hasContext value)
    && value != ""
    && builtins.stringLength value <= 128
    && builtins.match "[A-Za-z0-9._+-]+" value != null;

  accessType = lib.types.enum oauthLib.t3AccessValues;

  bearerType = lib.types.submodule {
    options = {
      httpBaseUrl = lib.mkOption {
        type = lib.types.str;
        description = "T3-normalized http(s) endpoint, for example `https://atlas.example.ts.net/`.";
      };
      wsBaseUrl = lib.mkOption {
        type = lib.types.str;
        description = "Matching ws(s) endpoint, for example `wss://atlas.example.ts.net/`.";
      };
      credentialFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Manual-mode private runtime bearer-token file. Forbidden with an owner executor.";
      };
    };
  };

  sshType = lib.types.submodule {
    options = {
      alias = lib.mkOption {
        type = lib.types.str;
        description = "SSH alias stored in the native desktop connection.";
      };
      hostname = lib.mkOption {
        type = lib.types.str;
        description = "SSH host stored in the native desktop connection.";
      };
      username = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "SSH username, or null for the OpenSSH default.";
      };
      port = lib.mkOption {
        type = lib.types.nullOr (lib.types.ints.between 1 65535);
        default = null;
        description = "SSH port (1-65535), or null for the OpenSSH default.";
      };
      credentialFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Manual-mode private runtime bearer credential. Forbidden with an owner executor.";
      };
    };
  };

  desktopType = lib.types.submodule {
    options = {
      bearer = lib.mkOption {
        type = lib.types.nullOr bearerType;
        default = null;
        description = "Direct bearer connection imported into the desktop keyring.";
      };
      ssh = lib.mkOption {
        type = lib.types.nullOr sshType;
        default = null;
        description = "SSH connection imported into the desktop keyring; OpenSSH owns host-key trust.";
      };
    };
  };

  ownerType = lib.types.submodule {
    options = {
      host = lib.mkOption {
        type = lib.types.str;
        description = "Local hostname/loopback or an already-trusted SSH alias; OpenSSH owns host-key trust.";
      };
      t3 = lib.mkOption {
        type = lib.types.str;
        description = "Explicit absolute T3/M3/Canicode CLI path on the target.";
      };
      baseDir = lib.mkOption {
        type = lib.types.str;
        description = "Explicit absolute T3/M3/Canicode data directory on the target.";
      };
    };
  };

  peerType = lib.types.submodule {
    options = {
      environmentId = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Expected environment id. Optional with an owner executor; a declared value is cross-checked.";
      };
      access = lib.mkOption {
        type = accessType;
        description = "Explicit MCP client access granted to this environment.";
      };
      urls = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [];
        description = "Peer origins tried in order (for example, LAN first and VPN second). Plain http is accepted only for loopback or Tailscale.";
      };
      owner = lib.mkOption {
        type = lib.types.nullOr ownerType;
        default = null;
        description = "Optional same-owner executor. When set, pairing codes and desktop tokens are minted natively.";
      };
      pairingCodeFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Private one-time `t3 pair` code file, read once only when a link must be made.";
      };
      desktop = lib.mkOption {
        type = lib.types.nullOr desktopType;
        default = null;
        description = "Native desktop connections to import for this verified peer.";
      };
    };
  };

  mkEnrollmentOptions = {
    defaultEnable ? false,
  }: {
    enable = lib.mkOption {
      type = lib.types.bool;
      default = defaultEnable;
      description = "Whether to enable this native T3/M3/Canicode environment and client enrollment.";
    };

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.provenance-t3-enroll;
      defaultText = lib.literalMD "`self.packages.<system>.provenance-t3-enroll`";
      description = "Native enrollment helper.";
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = config.home.username;
      defaultText = lib.literalExpression "config.home.username";
      description = "Existing Unix user whose own environments are enrolled.";
    };

    baseDir = lib.mkOption {
      type = lib.types.str;
      description = "Explicit local data directory used for every list/link. Must already exist, owned by user, not group/other-writable.";
    };

    t3 = lib.mkOption {
      type = lib.types.str;
      default = "t3";
      description = "CLI command or absolute path.";
    };

    desktop = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Desktop command or absolute path; required when a peer declares desktop routes.";
    };

    wrapperName = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional convenience wrapper command name installed in home.packages with PROVENANCE_T3_ENROLL_MANIFEST set to manifestFile (for example `m3-enroll` or `c2-enroll`).";
    };

    peers = lib.mkOption {
      type = lib.types.listOf peerType;
      default = [];
      description = "Own-user environments to enroll and pair clients against.";
    };

    manifest = lib.mkOption {
      type = lib.types.attrs;
      readOnly = true;
      description = "Rendered non-secret enrollment manifest.";
    };

    manifestFile = lib.mkOption {
      type = lib.types.path;
      readOnly = true;
      description = "Rendered non-secret enrollment manifest. Pass it to `provenance-t3-enroll --manifest`.";
    };
  };

  mkManifest = entry:
    oauthLib.mkT3EnrollmentManifest {
      inherit (entry) user baseDir t3 desktop peers;
    };

  mkManifestFile = fileName: manifest:
    pkgs.writeText fileName (builtins.toJSON manifest);

  mkWrapper = entry:
    pkgs.runCommand "provenance-t3-enroll-wrapper-${entry.wrapperName}" {
      nativeBuildInputs = [pkgs.makeBinaryWrapper];
    } ''
      mkdir -p "$out/bin"
      makeBinaryWrapper ${lib.escapeShellArg (lib.getExe entry.package)} "$out/bin/${entry.wrapperName}" \
        --set-default PROVENANCE_T3_ENROLL_MANIFEST ${lib.escapeShellArg (toString entry.manifestFile)}
    '';

  mkAssertions = prefix: entry: let
    secretPaths =
      lib.concatMap (
        peer:
          lib.optional (peer.pairingCodeFile != null) peer.pairingCodeFile
          ++ lib.optionals (peer.desktop != null) (
            lib.optional (peer.desktop.bearer != null && peer.desktop.bearer.credentialFile != null) peer.desktop.bearer.credentialFile
            ++ lib.optional (peer.desktop.ssh != null && peer.desktop.ssh.credentialFile != null) peer.desktop.ssh.credentialFile
          )
      )
      entry.peers;
    desktopUsed = lib.any (peer: peer.desktop != null) entry.peers;
  in [
    {
      assertion = oauthLib.isValidT3User entry.user && entry.user == config.home.username;
      message = "${prefix}.user must match config.home.username and satisfy user validation rules.";
    }
    {
      assertion = entry.wrapperName == null || isWrapperName entry.wrapperName;
      message = "${prefix}.wrapperName must be null or a bare command name ([A-Za-z0-9._+-]+) without Nix string context.";
    }
    {
      assertion =
        lib.all (
          peer:
            (peer.environmentId == null || oauthLib.isValidT3EnvironmentId peer.environmentId)
            && oauthLib.isValidT3Access peer.access
            && (peer.owner == null || oauthLib.isValidT3OwnerHost peer.owner.host)
            && (
              peer.desktop
              == null
              || peer.desktop.ssh == null
              || (
                oauthLib.isValidT3SshField peer.desktop.ssh.alias
                && oauthLib.isValidT3SshField peer.desktop.ssh.hostname
                && (peer.desktop.ssh.username == null || oauthLib.isValidT3SshField peer.desktop.ssh.username)
              )
            )
        )
        entry.peers;
      message = "${prefix} peer metadata (environmentId, access, owner.host, desktop.ssh fields) must satisfy provenance-t3-enroll field rules without Nix string context.";
    }
    {
      assertion = runtimeDirPath entry.baseDir;
      message = "${prefix}.baseDir must be an explicit absolute runtime path outside the Nix store.";
    }
    {
      assertion =
        lib.all (
          peer:
            peer.owner
            == null
            || (absolutePath peer.owner.t3 && runtimeDirPath peer.owner.baseDir)
        )
        entry.peers;
      message = "${prefix} owner t3/baseDir must be explicit absolute paths; baseDir must stay outside the Nix store.";
    }
    {
      assertion = commandPath entry.t3;
      message = "${prefix}.t3 must be an absolute path or a bare command name.";
    }
    {
      assertion = entry.desktop == null || commandPath entry.desktop;
      message = "${prefix}.desktop must be null, an absolute path, or a bare command name.";
    }
    {
      assertion = lib.all privatePath secretPaths;
      message = "${prefix} secret files must be literal private runtime paths, never the Nix store.";
    }
    {
      assertion = !desktopUsed || entry.desktop != null;
      message = "${prefix}.desktop is required when a peer declares desktop routes.";
    }
    {
      assertion =
        lib.all (
          peer:
            builtins.length peer.urls
            >= 1
            && builtins.length peer.urls <= 8
            && lib.all credentialSafeOrigin peer.urls
        )
        entry.peers;
      message = "${prefix} peers must declare 1 to 8 credential-safe bare origin URLs (https://, or plain http:// only on loopback/Tailscale) without credentials or Nix string context.";
    }
    {
      assertion = let
        allValidUrls = lib.all (peer: lib.all credentialSafeOrigin peer.urls) entry.peers;
        allOrigins = lib.concatMap (peer: map canonicalOrigin peer.urls) entry.peers;
      in
        !allValidUrls || builtins.length allOrigins == builtins.length (lib.unique allOrigins);
      message = "${prefix} canonical peer URLs must be unique within and across peers.";
    }
    {
      assertion =
        lib.all (
          peer:
            peer.desktop
            == null
            || peer.desktop.bearer == null
            || matchingBearerUrls peer.urls peer.desktop.bearer.httpBaseUrl peer.desktop.bearer.wsBaseUrl
        )
        entry.peers;
      message = "${prefix} desktop bearer URLs must be canonical, credential-safe, matching http(s)/ws(s) origin URLs ending with '/', and belong to peer.urls.";
    }
    {
      assertion = lib.all (peer: peer.desktop == null || peer.desktop.bearer != null || peer.desktop.ssh != null) entry.peers;
      message = "${prefix} desktop routes must declare a bearer or SSH connection.";
    }
    {
      assertion = lib.all (peer: peer.desktop == null || peer.desktop.ssh == null || peer.desktop.ssh.username == null || peer.desktop.ssh.username == entry.user) entry.peers;
      message = "${prefix} SSH usernames must be the enrollment user or null.";
    }
    {
      assertion = lib.all (peer: peer.owner != null || peer.environmentId != null) entry.peers;
      message = "${prefix} peers without an owner executor must declare environmentId.";
    }
    {
      assertion = lib.all (peer: peer.owner == null || peer.pairingCodeFile == null) entry.peers;
      message = "${prefix} cannot combine an owner executor with a pairing code file.";
    }
    {
      assertion =
        lib.all (
          peer:
            peer.owner
            == null
            || peer.desktop == null
            || (
              (peer.desktop.bearer == null || peer.desktop.bearer.credentialFile == null)
              && (peer.desktop.ssh == null || peer.desktop.ssh.credentialFile == null)
            )
        )
        entry.peers;
      message = "${prefix} cannot combine an owner executor with desktop credential files.";
    }
    {
      assertion =
        lib.all (
          peer:
            peer.owner
            != null
            || peer.desktop == null
            || (
              (peer.desktop.bearer == null || peer.desktop.bearer.credentialFile != null)
              && (peer.desktop.ssh == null || peer.desktop.ssh.credentialFile != null)
            )
        )
        entry.peers;
      message = "${prefix} manual desktop routes require credentialFile.";
    }
    {
      assertion = let
        ids = builtins.filter (id: id != null) (map (peer: peer.environmentId) entry.peers);
      in
        builtins.length ids == builtins.length (lib.unique ids);
      message = "${prefix} environment ids must be unique.";
    }
  ];

  singletonManifest = mkManifest cfg;
  singletonManifestFile = mkManifestFile "nix-provenance-t3-enrollment.json" singletonManifest;

  enabledEntries =
    lib.optional cfg.enable {
      prefix = "nix-provenance.t3Enrollment";
      entry = cfg;
    }
    ++ lib.mapAttrsToList (name: entry: {
      prefix = "nix-provenance.t3Enrollments.${name}";
      inherit entry;
    }) (lib.filterAttrs (_: entry: entry.enable) namedCfgs);

  wrapperNames = builtins.filter (name: name != null) (map (item: item.entry.wrapperName) enabledEntries);

  enrollmentSubmodule = lib.types.submodule ({
    name,
    config,
    ...
  }: let
    subManifest = mkManifest config;
  in {
    options = mkEnrollmentOptions {defaultEnable = true;};
    config = lib.mkIf config.enable {
      manifest = subManifest;
      manifestFile = mkManifestFile "nix-provenance-t3-enrollment-${name}.json" subManifest;
    };
  });
in {
  options.nix-provenance.t3Enrollment = mkEnrollmentOptions {defaultEnable = false;};

  options.nix-provenance.t3Enrollments = lib.mkOption {
    type = lib.types.attrsOf enrollmentSubmodule;
    default = {};
    description = "Named T3/M3/Canicode environment and client enrollments that can coexist in the same Home Manager profile.";
  };

  config = lib.mkMerge [
    (lib.mkIf cfg.enable {
      nix-provenance.t3Enrollment.manifest = singletonManifest;
      nix-provenance.t3Enrollment.manifestFile = singletonManifestFile;
    })
    (lib.mkIf (enabledEntries != []) {
      assertions =
        lib.concatMap (item: mkAssertions item.prefix item.entry) enabledEntries
        ++ [
          {
            assertion = builtins.length wrapperNames == builtins.length (lib.unique wrapperNames);
            message = "nix-provenance.t3Enrollment and nix-provenance.t3Enrollments must declare unique wrapperName values.";
          }
        ];

      home.packages =
        lib.unique (map (item: item.entry.package) enabledEntries)
        ++ lib.concatMap (item: lib.optional (item.entry.wrapperName != null) (mkWrapper item.entry)) enabledEntries;
    })
  ];
}
