//! Validate the original wire spelling before URL parsers can normalize it.

use crate::CliError;
use std::path::Path;
use url::{Position, Url};
use zeroize::Zeroizing;

type Result<T, E = CliError> = std::result::Result<T, E>;
const GOOGLE: &str = "https://accounts.google.com";
const MAX_URL_BYTES: usize = 16 * 1024;
const MAX_STATE_BYTES: usize = 512;

#[derive(Debug, PartialEq, Eq)]
pub enum CommandKind {
    AgyLogin,
    Generic { authorization_origin: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopbackHost {
    Localhost,
    Ipv4Loopback,
    Ipv6Loopback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallbackOutcome {
    Code,
    Error,
}

pub struct LoopbackFlow {
    pub auth_url: Zeroizing<String>,
    pub redirect_host: LoopbackHost,
    pub redirect_port: u16,
    pub redirect_authority: String,
    pub redirect_path: String,
    pub state: Zeroizing<String>,
}

fn invalid() -> CliError {
    CliError::validation("invalid OAuth loopback flow")
}

pub(super) fn valid_argv(argv: &[String]) -> bool {
    argv.first().is_some_and(|exe| !exe.is_empty()) && argv.iter().all(|arg| !arg.contains('\0'))
}

pub fn validate_command_and_origin(
    argv: &[String],
    authorization_origin: Option<&str>,
) -> Result<CommandKind> {
    if !valid_argv(argv) {
        return Err(CliError::validation("invalid login command"));
    }
    let exe = &argv[0];
    if Path::new(exe).file_name().is_some_and(|name| name == "agy") {
        if !exe.ends_with("agy")
            || argv[1..] != ["login"]
            || authorization_origin.is_some_and(|s| s != GOOGLE)
        {
            return Err(CliError::validation("invalid agy login command or origin"));
        }
        return Ok(CommandKind::AgyLogin);
    }
    let origin = authorization_origin
        .ok_or_else(|| CliError::validation("authorization origin required"))?;
    Ok(CommandKind::Generic {
        authorization_origin: normalized_origin(origin)?,
    })
}

fn check_wire(value: &str) -> Result<()> {
    if value.len() > MAX_URL_BYTES
        || value.contains(['#', '\\'])
        || value
            .chars()
            .any(|c| c.is_ascii_whitespace() || c.is_control())
    {
        return Err(invalid());
    }
    Ok(())
}

fn authority_and_path(value: &str) -> (&str, &str) {
    value.split_at(value.find('/').unwrap_or(value.len()))
}

// Parse only the HTTPS authority. Never put OAuth query values in a Url,
// and never use a normalized path to decide which endpoint was requested.
fn https_parts(base: &str) -> Result<(String, &str)> {
    let (scheme, rest) = base.split_once("://").ok_or_else(invalid)?;
    let (authority, path) = authority_and_path(rest);
    if !scheme.eq_ignore_ascii_case("https")
        || authority.is_empty()
        || authority.contains(['@', '%'])
        || authority.ends_with(':')
    {
        return Err(invalid());
    }
    let url = Url::parse(&base[..base.len() - path.len()]).map_err(|_| invalid())?;
    Ok((url.origin().ascii_serialization(), path))
}

fn normalized_origin(origin: &str) -> Result<String> {
    check_wire(origin)?;
    if origin.contains('?') {
        return Err(invalid());
    }
    let (origin, path) = https_parts(origin)?;
    if !matches!(path, "" | "/") {
        return Err(invalid());
    }
    Ok(origin)
}

// The URL crate's form decoder replaces malformed UTF-8. Decode exactly one
// layer instead, validating even the fields that the flow doesn't consume.
fn decode_into(raw: &str, form: bool, out: &mut Vec<u8>) -> Result<()> {
    let mut bytes = raw.bytes();
    let hex = |b: u8| char::from(b).to_digit(16).map(|d| d as u8);
    while let Some(b) = bytes.next() {
        let decoded = match b {
            b'%' => {
                let hi = bytes.next().and_then(hex).ok_or_else(invalid)?;
                let lo = bytes.next().and_then(hex).ok_or_else(invalid)?;
                hi << 4 | lo
            }
            b'+' if form => b' ',
            _ => b,
        };
        out.push(decoded);
    }
    Ok(())
}

fn decoded_text(bytes: &[u8]) -> Result<&str> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    if text.chars().any(char::is_control) {
        return Err(invalid());
    }
    Ok(text)
}

fn visit_query(query: &str, mut visit: impl FnMut(&str, &str) -> Result<()>) -> Result<()> {
    let mut scratch = Zeroizing::new(Vec::with_capacity(query.len()));
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        scratch.clear();
        decode_into(key, true, &mut scratch)?;
        let split = scratch.len();
        decode_into(value, true, &mut scratch)?;
        let (key, value) = scratch.split_at(split);
        visit(decoded_text(key)?, decoded_text(value)?)?;
    }
    Ok(())
}

fn check_path(path: &str) -> Result<()> {
    if path.contains("//") {
        return Err(invalid());
    }
    let mut scratch = Vec::new();
    for segment in path.split('/') {
        let segment = if segment.contains('%') {
            scratch.clear();
            decode_into(segment, false, &mut scratch)?;
            decoded_text(&scratch)?
        } else {
            segment
        };
        if matches!(segment, "." | "..") || segment.contains(['/', '\\', '?', '#']) {
            return Err(invalid());
        }
    }
    Ok(())
}

fn redirect_parts(uri: &str) -> Result<(LoopbackHost, u16, String, String)> {
    check_wire(uri)?;
    if uri.contains('?') {
        return Err(invalid());
    }
    let (raw, path) = authority_and_path(uri.strip_prefix("http://").ok_or_else(invalid)?);
    let path = if path.is_empty() { "/" } else { path };
    check_path(path)?;
    let parsed = Url::parse(uri).map_err(|_| invalid())?;
    // URL parsers accept short, octal and hex IPv4, expanded IPv6, credentials,
    // leading zeroes in ports and dot segments. None are wire-equivalent here.
    if raw != &parsed[Position::BeforeHost..Position::AfterPort] || path != parsed.path() {
        return Err(invalid());
    }
    let host = match parsed.host_str() {
        Some("localhost") => LoopbackHost::Localhost,
        Some("127.0.0.1") => LoopbackHost::Ipv4Loopback,
        Some("[::1]") => LoopbackHost::Ipv6Loopback,
        _ => return Err(invalid()),
    };
    let port = parsed.port().filter(|&p| p >= 1024).ok_or_else(invalid)?;
    Ok((host, port, raw.into(), path.into()))
}

impl LoopbackFlow {
    pub fn parse(url: &str, origin: &str) -> Result<Self> {
        Self::parse_inner(url, &normalized_origin(origin)?, false)
    }

    pub fn parse_for_command(url: &str, kind: &CommandKind) -> Result<Self> {
        match kind {
            CommandKind::AgyLogin => Self::parse_inner(url, GOOGLE, true),
            CommandKind::Generic {
                authorization_origin,
            } => Self::parse(url, authorization_origin),
        }
    }

    fn parse_inner(url: &str, origin: &str, agy: bool) -> Result<Self> {
        check_wire(url)?;
        let (base, query) = url.split_once('?').ok_or_else(invalid)?;
        let (actual, path) = https_parts(base)?;
        if actual != origin || (agy && !matches!(path, "/o/oauth2/auth" | "/o/oauth2/v2/auth")) {
            return Err(invalid());
        }
        check_path(path)?;
        let mut code = false;
        let mut state = None;
        let mut redirect = None;
        visit_query(query, |key, value| {
            match key {
                "response_type" if !code && value == "code" => code = true,
                "state" if state.is_none() && (1..=MAX_STATE_BYTES).contains(&value.len()) => {
                    state = Some(Zeroizing::new(value.to_owned()));
                }
                "redirect_uri" if redirect.is_none() => redirect = Some(redirect_parts(value)?),
                "response_type" | "state" | "redirect_uri" => return Err(invalid()),
                _ => {}
            }
            Ok(())
        })?;
        if !code {
            return Err(invalid());
        }
        let (redirect_host, redirect_port, redirect_authority, redirect_path) =
            redirect.ok_or_else(invalid)?;
        let state = state.ok_or_else(invalid)?;
        Ok(Self {
            auth_url: Zeroizing::new(url.to_owned()),
            redirect_host,
            redirect_port,
            redirect_authority,
            redirect_path,
            state,
        })
    }

    pub fn validate_target(&self, target: &str) -> Result<CallbackOutcome> {
        check_wire(target)?;
        let (path, query) = target.split_once('?').ok_or_else(invalid)?;
        if !path.starts_with('/') || path.starts_with("//") || path != self.redirect_path {
            return Err(invalid());
        }
        let mut matched = false;
        let mut outcome = None;
        visit_query(query, |key, value| {
            match key {
                "state" if !matched && same_state(&self.state, value) => matched = true,
                "code" | "error" if outcome.is_none() && !value.is_empty() => {
                    outcome = Some(if key == "code" {
                        CallbackOutcome::Code
                    } else {
                        CallbackOutcome::Error
                    });
                }
                "state" | "code" | "error" => return Err(invalid()),
                _ => {}
            }
            Ok(())
        })?;
        outcome.filter(|_| matched).ok_or_else(invalid)
    }
}

// Do not short circuit at the first differing byte of an equal-length state.
fn same_state(expected: &str, actual: &str) -> bool {
    expected.len() == actual.len()
        && expected
            .bytes()
            .zip(actual.bytes())
            .fold(0, |diff, (a, b)| diff | std::hint::black_box(a ^ b))
            == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic values, with the path and parameter names observed in agy 1.5.29.
    const AGY: &str = concat!(
        "https://accounts.google.com/o/oauth2/auth?access_type=offline&client_id=fixture",
        "&code_challenge=synthetic&code_challenge_method=S256&prompt=consent",
        "&redirect_uri=http%3A%2F%2Flocalhost%3A43123%2Fauth%2Fcallback",
        "&response_type=code&scope=one+two&state=sample%2Bstate",
    );
    const PROVIDER: &str = "https://provider.test";
    const QUERY: &str = "response_type=code&state=nonce&redirect_uri=http%3A%2F%2F127.0.0.1%3A1024";

    fn command(args: &[&str], origin: Option<&str>) -> Result<CommandKind> {
        validate_command_and_origin(
            &args.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            origin,
        )
    }

    fn with_redirect(redirect: &str) -> String {
        let encoded: String = url::form_urlencoded::byte_serialize(redirect.as_bytes()).collect();
        format!("{PROVIDER}/authorize?response_type=code&state=nonce&redirect_uri={encoded}")
    }

    fn reject<T>(result: Result<T>) {
        let error = result.err().expect("invalid input accepted");
        assert_eq!(error.to_string(), "invalid OAuth loopback flow");
        assert!(!format!("{error:?}").contains("CANARY"));
    }

    #[test]
    fn agy_is_exact_and_cannot_be_downgraded_to_generic() {
        for exe in ["agy", "/nix/store/example/bin/agy", "./agy"] {
            for origin in [None, Some(GOOGLE)] {
                assert_eq!(
                    command(&[exe, "login"], origin).unwrap(),
                    CommandKind::AgyLogin
                );
            }
        }
        for args in [
            &[][..],
            &[""],
            &["a\0"],
            &["a", "b\0c"],
            &["agy"],
            &["agy", "--status"],
            &["agy", "login", "--no-browser"],
            &["/bin/agy", "login", "--status"],
            &["agy", "--no-browser", "login"],
            &["agy", "login", ""],
            &["agy/", "login"],
            &["agy", "logout"],
        ] {
            assert!(command(args, Some(GOOGLE)).is_err(), "{args:?}");
        }
        for origin in [
            PROVIDER,
            "https://accounts.google.com/",
            "https://ACCOUNTS.GOOGLE.COM",
            "https://accounts.google.com:443",
        ] {
            assert!(command(&["agy", "login"], Some(origin)).is_err());
        }
        assert!(command(&["not-agy", "login"], None).is_err());
        let kind = command(
            &["/bin/not-agy", "login", "--flag"],
            Some("HTTPS://PROVIDER.test:443/"),
        )
        .unwrap();
        assert_eq!(
            kind,
            CommandKind::Generic {
                authorization_origin: PROVIDER.into()
            }
        );
        assert!(
            LoopbackFlow::parse_for_command(&format!("{PROVIDER}/login?{QUERY}"), &kind).is_ok()
        );
    }

    #[test]
    fn generic_requires_an_origin_not_a_url_prefix() {
        for origin in [
            "",
            "http://provider.test",
            "file:///provider.test",
            "https:provider.test",
            "https:///provider.test",
            "https://",
            "https://provider.test:",
            "https://provider.test:65536",
            "https://@provider.test",
            "https://user:CANARY@provider.test",
            "https://provider.test/x",
            "https://provider.test/.",
            "https://provider.test/a/..",
            "https://provider.test//",
            "https://provider.test/?",
            "https://provider.test#",
            "https://provider.test\\",
            " https://provider.test",
            "https://provider.test\n",
        ] {
            reject(command(&["tool"], Some(origin)));
            reject(LoopbackFlow::parse(&format!("{PROVIDER}?{QUERY}"), origin));
        }
        let kind = command(&["tool"], Some("https://PROVIDER.test:8443/")).unwrap();
        assert_eq!(
            kind,
            CommandKind::Generic {
                authorization_origin: "https://provider.test:8443".into()
            }
        );
        let url = format!("{PROVIDER}:8443/other?{QUERY}");
        assert!(LoopbackFlow::parse_for_command(&url, &kind).is_ok());
        reject(LoopbackFlow::parse(&url, PROVIDER));
    }

    #[test]
    fn native_fixture_preserves_pkce_scopes_and_exact_target() {
        for url in [AGY.to_owned(), AGY.replace("/auth?", "/v2/auth?")] {
            let flow = LoopbackFlow::parse_for_command(&url, &CommandKind::AgyLogin).unwrap();
            assert_eq!(flow.auth_url.as_str(), url);
            assert_eq!(flow.redirect_host, LoopbackHost::Localhost);
            assert_eq!(flow.redirect_port, 43123);
            assert_eq!(flow.redirect_authority, "localhost:43123");
            assert_eq!(flow.redirect_path, "/auth/callback");
            assert_eq!(flow.state.as_str(), "sample+state");
            assert_eq!(
                flow.validate_target("/auth/callback?code=x&state=sample%2Bstate")
                    .unwrap(),
                CallbackOutcome::Code
            );
            reject(flow.validate_target("/auth/callback?code=x&state=sample+state"));
        }
        for prefix in [
            "https://accounts.google.com.evil.test/o/oauth2/auth",
            "https://evil.test/o/oauth2/auth",
            "https://accounts.google.com:8443/o/oauth2/auth",
            "https://accounts.google.com/o/oauth2/auth/",
            "https://accounts.google.com/x/../o/oauth2/auth",
            "https://accounts.google.com/%2e/o/oauth2/auth",
            "https://accounts.google.com/oauth",
            "https://accounts.google.com/o/oauth2/%61uth",
        ] {
            reject(LoopbackFlow::parse_for_command(
                &format!("{prefix}?{QUERY}"),
                &CommandKind::AgyLogin,
            ));
        }
    }

    #[test]
    fn reject_unsafe_authorization_spellings_and_origin_confusion() {
        for base in [
            "http://provider.test",
            "ftp://provider.test",
            "//provider.test",
            "https:/provider.test",
            "https:////provider.test",
            "https://provider.test.evil.test/",
            "https://provider.test@evil.test",
            "https://user:CANARY@provider.test",
            "https://@provider.test",
            "https://provider.test\\@evil.test",
            "https://provider.test#fragment",
            "https://provider.test./",
            "https://provi\nder.test",
            " https://provider.test",
            "https://provider.test/a b",
            "https://provider.test/%FF",
            "https://provider.test/%",
            "https://provider.test:CANARY",
        ] {
            reject(LoopbackFlow::parse(&format!("{base}?{QUERY}"), PROVIDER));
        }
        for suffix in ["#", "#CANARY", " ", "\r", "\n", "\t", "\0", "\x7f", "\x1b"] {
            reject(LoopbackFlow::parse(
                &format!("{PROVIDER}?{QUERY}{suffix}"),
                PROVIDER,
            ));
        }
    }

    #[test]
    fn strict_authorization_parameters_and_decoded_byte_limits() {
        let redirect = "redirect_uri=http://localhost:1024";
        for query in [
            String::new(),
            "response_type=code&state=x".into(),
            format!("state=x&{redirect}"),
            format!("response_type=code&{redirect}"),
            format!("response_type=token&state=x&{redirect}"),
            format!("response_type=code&state=&{redirect}"),
            format!("response_type=code&state={}&{redirect}", "a".repeat(513)),
            format!(
                "response_type=code&state={}&{redirect}",
                "%C3%A9".repeat(257)
            ),
            format!("{QUERY}&state=nonce"),
            format!("{QUERY}&st%61te="),
            format!("{QUERY}&response%5Ftype=code"),
            format!("{QUERY}&{redirect}"),
            format!("{QUERY}&redirect%5furi="),
            format!("{QUERY}&extra=%"),
            format!("{QUERY}&bad%f=x"),
            format!("{QUERY}&bad=%G1"),
            format!("{QUERY}&x=%ff"),
            format!("{QUERY}&%c0%af=x"),
            format!("{QUERY}&x=%00"),
        ] {
            reject(LoopbackFlow::parse(
                &format!("{PROVIDER}?{query}"),
                PROVIDER,
            ));
        }
        let url = format!(
            "{PROVIDER}?extra=a&st%61te={}&{redirect}&response_type=c%6Fde&extra=b",
            "%C3%A9".repeat(256)
        );
        let flow = LoopbackFlow::parse(&url, PROVIDER).unwrap();
        assert_eq!(flow.state.as_str(), "é".repeat(256));
        assert_eq!(flow.redirect_path, "/");
    }

    #[test]
    fn only_literal_loopback_authorities_with_explicit_unprivileged_ports() {
        for (host, kind) in [
            ("localhost", LoopbackHost::Localhost),
            ("127.0.0.1", LoopbackHost::Ipv4Loopback),
            ("[::1]", LoopbackHost::Ipv6Loopback),
        ] {
            for port in [1024, 65535] {
                let authority = format!("{host}:{port}");
                let flow =
                    LoopbackFlow::parse(&with_redirect(&format!("http://{authority}")), PROVIDER)
                        .unwrap();
                assert_eq!(flow.redirect_host, kind);
                assert_eq!(flow.redirect_port, port);
                assert_eq!(flow.redirect_authority, authority);
                assert_eq!(flow.redirect_path, "/");
                assert_eq!(
                    flow.validate_target("/?state=nonce&code=y").unwrap(),
                    CallbackOutcome::Code
                );
            }
        }
        for host in [
            "localhost.",
            "LOCALHOST",
            "localhost.evil.test",
            "%6cocalhost",
            "localhost%00",
            "evil.test",
            "0.0.0.0",
            "127.0.0.2",
            "0x7f000001",
            "0x7f.0.0.1",
            "127.1",
            "127.0.1",
            "0177.0.0.1",
            "127.0.0.01",
            "2130706433",
            "127.0.0.1.",
            "[::]",
            "[0:0:0:0:0:0:0:1]",
            "[::ffff:127.0.0.1]",
            "[::1%25lo]",
            "::1",
            "user@localhost",
            "@localhost",
            "u:CANARY@127.0.0.1",
            "localhost@evil.test",
        ] {
            reject(LoopbackFlow::parse(
                &with_redirect(&format!("http://{host}:8080/")),
                PROVIDER,
            ));
        }
        for port in [
            "", ":", ":0", ":80", ":1023", ":08080", ":+8080", ":65536", ":9x", ": 8080",
        ] {
            reject(LoopbackFlow::parse(
                &with_redirect(&format!("http://localhost{port}/")),
                PROVIDER,
            ));
        }
    }

    #[test]
    fn redirect_is_single_decoded_and_never_normalized() {
        for uri in [
            "https://localhost:8080/",
            "HTTP://localhost:8080",
            "http:localhost:8080",
            "http:///localhost:8080",
            "http%3A%2F%2Flocalhost%3A8080",
            "http://localhost:8080\\@evil.test/",
            "http://localhost:8080\n",
        ] {
            reject(LoopbackFlow::parse(&with_redirect(uri), PROVIDER));
        }
        for path in [
            "/?",
            "/?code=x",
            "/#",
            "/#x",
            "/./",
            "/../",
            "/foo/..",
            "/foo/.",
            "//",
            "/a//b",
            "/a\\b",
            "/x/%2e%2E/y",
            "/x/.%2e/y",
            "/%2E",
            "/a%2fb",
            "/%5C",
            "/%00",
            "/%FF",
            "/bad%",
        ] {
            reject(LoopbackFlow::parse(
                &with_redirect(&format!("http://localhost:8080{path}")),
                PROVIDER,
            ));
        }
        let flow =
            LoopbackFlow::parse(&with_redirect("http://[::1]:8080/a%20b/+"), PROVIDER).unwrap();
        assert_eq!(flow.redirect_path, "/a%20b/+");
        assert_eq!(
            flow.validate_target("/a%20b/+?state=nonce&code=y").unwrap(),
            CallbackOutcome::Code
        );
        reject(flow.validate_target("/a%20b/%2B?state=nonce&code=y"));
    }

    #[test]
    fn callback_requires_exact_path_matching_state_and_code_xor_error() {
        let flow =
            LoopbackFlow::parse(&with_redirect("http://localhost:8080/cb"), PROVIDER).unwrap();
        for path in [
            "",
            "cb",
            "*",
            "/CB",
            "/cb/",
            "//cb",
            "/%63b",
            "/a/../cb",
            "http://localhost:8080/cb",
            "/cb\\",
            "/cb#",
        ] {
            reject(flow.validate_target(&format!("{path}?state=nonce&code=CANARY")));
        }
        for query in [
            "",
            "state=nonce",
            "code=CANARY",
            "state=&code=x",
            "state=noncE&code=x",
            "state=nonce0&error=x",
            "state=nonce&code",
            "state=nonce&code=",
            "state=nonce&error=",
            "state=nonce&code=x&error=y",
            "error=x&state=nonce&code=",
            "state=nonce&code=x&code=y",
            "state=nonce&error=x&%65rror=y",
            "code=x&state=nonce&%73tate=nonce",
            "state=nonce&code=x&c%6fde=",
            "state=nonce&code=x#",
            "state=nonce&code=x y",
            "state=nonce&code=x\r\n",
            "state=nonce&code=x\x7f",
            "state=nonce&code=x\u{85}",
            "state=nonce&error=%C2%85",
            "state=nonce&code=x%0d%0a",
            "state=nonce&code=%ff",
            "state=nonce&error=%AZ",
            "state=nonce&code=x&%f=v",
            "state=nonce&code=x&unrelated=%",
            "state=nonce&code=x&%ff=y",
            "state=nonce&code=x&u=%ed%a0%80",
        ] {
            reject(flow.validate_target(&format!("/cb?{query}")));
        }
        assert_eq!(
            flow.validate_target("/cb?x=a+b&code=a%26b%3Dc&x=b&%73tate=no%6ece&empty")
                .unwrap(),
            CallbackOutcome::Code
        );
        assert_eq!(
            flow.validate_target("/cb?error_description=a+b&%65rror=access_denied&state=nonce")
                .unwrap(),
            CallbackOutcome::Error
        );
        let flow = LoopbackFlow::parse(
            &format!("{PROVIDER}?{}", QUERY.replace("nonce", "a+b%252B")),
            PROVIDER,
        )
        .unwrap();
        assert_eq!(
            flow.validate_target("/?code=x&state=a%20b%252B").unwrap(),
            CallbackOutcome::Code
        );
        reject(flow.validate_target("/?code=x&state=a+b%2B"));
    }

    #[test]
    fn both_wire_limits_are_inclusive_byte_limits() {
        let mut url = format!("{PROVIDER}?{QUERY}&pad=");
        url.push_str(&"x".repeat(MAX_URL_BYTES - url.len()));
        let flow = LoopbackFlow::parse(&url, PROVIDER).unwrap();
        url.push('x');
        reject(LoopbackFlow::parse(&url, PROVIDER));
        let mut target = "/?state=nonce&code=".to_owned();
        target.push_str(&"x".repeat(MAX_URL_BYTES - target.len()));
        assert_eq!(
            flow.validate_target(&target).unwrap(),
            CallbackOutcome::Code
        );
        target.push('x');
        reject(flow.validate_target(&target));
    }
}
