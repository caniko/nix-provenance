{
  lib,
  stdenvNoCC,
  fetchurl,
  makeBinaryWrapper,
}: let
  pname = "protonvpn-wg-confgen";
  version = "0.19.1";
  sources = {
    aarch64-linux = {
      arch = "arm64";
      hash = "sha256-BXlQdbzqRaaL8RyNwhHOS2CVrFK49XzWr/+H/A8M5L0=";
    };
    x86_64-linux = {
      arch = "amd64";
      hash = "sha256-hLn7Dkv4BOk1JAz9M75NIFmil0/al6DGNiYQfv6fR5M=";
    };
  };
  source = sources.${stdenvNoCC.hostPlatform.system};
  homepage = "https://github.com/hatemosphere/${pname}";
in
  stdenvNoCC.mkDerivation {
    inherit pname version;
    src = fetchurl {
      url = "${homepage}/releases/download/v${version}/${pname}_${version}_linux_${source.arch}.tar.gz";
      inherit (source) hash;
    };
    sourceRoot = ".";
    nativeBuildInputs = [makeBinaryWrapper];
    installPhase = ''
      runHook preInstall
      install -Dm755 ${pname} "$out/bin/${pname}"
      # Keep profile generation independent of cached desktop sessions.
      wrapProgram "$out/bin/${pname}" --add-flag --no-session
      runHook postInstall
    '';
    meta = {
      inherit homepage;
      description = "Unofficial CLI for generating Proton VPN WireGuard profiles";
      mainProgram = pname;
      license = lib.licenses.gpl3Only;
      sourceProvenance = [lib.sourceTypes.binaryNativeCode];
      platforms = builtins.attrNames sources;
    };
  }
