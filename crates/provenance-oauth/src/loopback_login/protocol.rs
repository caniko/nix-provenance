//! Versioned, LF-terminated messages exchanged over the worker's stdio.

use super::flow::{CommandKind, valid_argv, validate_command_and_origin};
use crate::CliError;
use serde::de::{
    DeserializeOwned, IntoDeserializer, MapAccess, Visitor, value::MapAccessDeserializer,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

pub const PROTOCOL_VERSION: u8 = 1;
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
pub const DEFAULT_TIMEOUT_SECS: u64 = 300;
pub const MIN_TIMEOUT_SECS: u64 = 1;
pub const MAX_TIMEOUT_SECS: u64 = 900;

type Result<T, E = CliError> = std::result::Result<T, E>;
const INVALID_FRAME: &str = "invalid login protocol frame";

fn protocol_error() -> CliError {
    CliError::runtime(INVALID_FRAME)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    SignedIn,
    AlreadySignedIn,
}

#[derive(Serialize)]
pub struct OutcomeOutput {
    pub outcome: Outcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureReason {
    DesktopUnavailable,
    StatusFailed,
    AuthorizationDenied,
    CallbackPortBusy,
    BrowserLaunchFailed,
    ChildExitedEarly,
    CallbackRelayFailed,
    ProtocolError,
    InvalidFlow,
    Timeout,
    Cancelled,
}

// Serde also accepts externally tagged maps for unit variants. The wire
// representation of an outcome or failure is always a single string.
fn string_enum<'de, D: Deserializer<'de>, T: DeserializeOwned>(
    d: D,
) -> std::result::Result<T, D::Error> {
    T::deserialize(String::deserialize(d)?.into_deserializer())
}

// Keep Serde's remote helper private: calling a public inherent `deserialize`
// directly would bypass the checks in the trait implementation. Request a
// map explicitly because Serde also accepts positional arrays for tagged enums.
macro_rules! checked_frame {
    (pub enum $name:ident {
        $($variant:ident { $($(#[$attr:meta])* $field:ident: $ty:ty,)+ },)+
    }) => {
        pub enum $name {
            $($variant { $($field: $ty,)+ },)+
        }

        const _: () = {
            type Frame = $name;

            #[derive(Serialize, Deserialize)]
            #[serde(remote = "Frame", tag = "type", rename_all = "snake_case", deny_unknown_fields)]
            enum Wire {
                $($variant { $($(#[$attr])* $field: $ty,)+ },)+
            }

            struct Object;

            impl<'de> Visitor<'de> for Object {
                type Value = Frame;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a login protocol object")
                }

                fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Frame, A::Error> {
                    Wire::deserialize(MapAccessDeserializer::new(map))
                }
            }

            impl<'de> Deserialize<'de> for $name {
                fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                    d.deserialize_map(Object)
                        .ok()
                        .filter(Self::valid)
                        .ok_or_else(|| serde::de::Error::custom(INVALID_FRAME))
                }
            }

            impl Serialize for $name {
                fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                    if !self.valid() {
                        return Err(serde::ser::Error::custom(INVALID_FRAME));
                    }
                    Wire::serialize(self, serializer)
                }
            }
        };
    };
}

checked_frame! {
    pub enum WorkerFrame {
        Ready {
            version: u8,
            host: String,
            user: String,
        },
        Authorize {
            version: u8,
            url: Zeroizing<String>,
        },
        Done {
            version: u8,
            #[serde(deserialize_with = "string_enum")]
            outcome: Outcome,
        },
        Failed {
            version: u8,
            #[serde(deserialize_with = "string_enum")]
            reason: FailureReason,
        },
    }
}

checked_frame! {
    pub enum ControllerFrame {
        Start {
            version: u8,
            argv: Vec<String>,
            timeout_seconds: u64,
            authorization_origin: Option<String>,
        },
        Callback {
            version: u8,
            target: Zeroizing<String>,
        },
    }
}

impl WorkerFrame {
    fn valid(&self) -> bool {
        match self {
            Self::Ready {
                version,
                host,
                user,
            } => *version == PROTOCOL_VERSION && !host.contains('\0') && !user.contains('\0'),
            Self::Authorize { version, url } => *version == PROTOCOL_VERSION && !url.contains('\0'),
            Self::Done { version, .. } | Self::Failed { version, .. } => {
                *version == PROTOCOL_VERSION
            }
        }
    }
}

impl ControllerFrame {
    fn valid(&self) -> bool {
        match self {
            Self::Start {
                version,
                argv,
                timeout_seconds,
                authorization_origin,
            } => {
                *version == PROTOCOL_VERSION
                    && valid_argv(argv)
                    && (MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(timeout_seconds)
                    && !authorization_origin
                        .as_deref()
                        .is_some_and(|s| s.contains('\0'))
            }
            Self::Callback { version, target } => {
                *version == PROTOCOL_VERSION && !target.contains('\0')
            }
        }
    }
}

/// The byte limit excludes LF. EOF is clean only between complete frames;
/// the caller must also check `ProtocolState::finish` at end of stream.
/// An error or cancellation after a partial read must end the exchange.
pub async fn read_bounded_line<R: AsyncBufRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<Option<T>> {
    let mut line = Zeroizing::new(Vec::new());
    loop {
        let chunk = reader.fill_buf().await.map_err(|_| protocol_error())?;
        if chunk.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err(protocol_error())
            };
        }
        let remaining = MAX_FRAME_BYTES - line.len();
        let n = chunk
            .iter()
            .take(remaining + 1)
            .position(|&b| b == b'\n')
            .unwrap_or(chunk.len());
        if n > remaining || chunk[..n].contains(&0) {
            return Err(protocol_error());
        }
        if n < chunk.len() {
            let bytes = if line.is_empty() {
                &chunk[..n]
            } else {
                line.extend_from_slice(&chunk[..n]);
                &line[..]
            };
            let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
            if bytes.contains(&b'\r') {
                return Err(protocol_error());
            }
            let frame = serde_json::from_slice(bytes).map_err(|_| protocol_error())?;
            reader.consume(n + 1);
            return Ok(Some(frame));
        }
        if line.is_empty() {
            // Avoid leaving copies of partial secrets in reallocated buffers.
            line.reserve_exact(MAX_FRAME_BYTES);
        }
        line.extend_from_slice(chunk);
        reader.consume(n);
    }
}

/// Serialize into bounded storage before writing anything to the transport.
pub async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    frame: &T,
) -> Result<()> {
    let mut bytes = Zeroizing::new(vec![0; MAX_FRAME_BYTES + 1]);
    let mut out = &mut bytes[..MAX_FRAME_BYTES];
    serde_json::to_writer(&mut out, frame).map_err(|_| protocol_error())?;
    let len = MAX_FRAME_BYTES - out.len();
    bytes[len] = b'\n';
    writer
        .write_all(&bytes[..=len])
        .await
        .map_err(|_| protocol_error())?;
    writer.flush().await.map_err(|_| protocol_error())
}

/// Unlike an NDJSON frame, command stdin is one JSON document through EOF.
pub fn parse_command_argv_json(bytes: &[u8]) -> Result<Vec<String>> {
    let invalid = || CliError::validation("invalid login command JSON");
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(invalid());
    }
    serde_json::from_slice::<Vec<String>>(bytes)
        .ok()
        .filter(|argv| valid_argv(argv))
        .ok_or_else(invalid)
}

#[derive(Default)]
pub struct ProtocolState(Phase);

#[derive(Default)]
enum Phase {
    #[default]
    AwaitReady,
    AwaitStart,
    Started {
        agy: bool,
    },
    VerifiedAgy,
    Authorized,
    Callback,
    Terminal,
    Invalid,
}

impl ProtocolState {
    /// Observe sent and received frames in wire order. Errors poison the exchange.
    pub fn on_worker(&mut self, frame: &WorkerFrame) -> Result<()> {
        use Phase::*;
        use WorkerFrame::*;
        let previous = std::mem::replace(&mut self.0, Invalid);
        if !frame.valid() {
            return Err(protocol_error());
        }
        self.0 = match (previous, frame) {
            (AwaitReady, Ready { .. }) => AwaitStart,
            (Started { .. }, Authorize { .. }) => Authorized,
            (
                VerifiedAgy,
                Done {
                    outcome: Outcome::AlreadySignedIn,
                    ..
                },
            )
            | (
                Callback,
                Done {
                    outcome: Outcome::SignedIn,
                    ..
                },
            )
            | (Started { .. } | VerifiedAgy | Authorized | Callback, Failed { .. }) => Terminal,
            _ => return Err(protocol_error()),
        };
        Ok(())
    }

    pub fn on_controller(&mut self, frame: &ControllerFrame) -> Result<()> {
        use Phase::*;
        let previous = std::mem::replace(&mut self.0, Invalid);
        if !frame.valid() {
            return Err(protocol_error());
        }
        self.0 = match (previous, frame) {
            (
                AwaitStart,
                ControllerFrame::Start {
                    argv,
                    authorization_origin,
                    ..
                },
            ) => {
                let kind = validate_command_and_origin(argv, authorization_origin.as_deref())
                    .map_err(|_| protocol_error())?;
                Started {
                    agy: kind == CommandKind::AgyLogin,
                }
            }
            (Authorized, ControllerFrame::Callback { .. }) => Callback,
            _ => return Err(protocol_error()),
        };
        Ok(())
    }

    /// Only call after a positive native status check, never on a peer's `done` alone.
    pub fn confirm_agy_signed_in(&mut self) -> Result<()> {
        if !matches!(self.0, Phase::Started { agy: true }) {
            self.0 = Phase::Invalid;
            return Err(protocol_error());
        }
        self.0 = Phase::VerifiedAgy;
        Ok(())
    }

    pub fn finish(self) -> Result<()> {
        if matches!(self.0, Phase::Terminal) {
            Ok(())
        } else {
            Err(protocol_error())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{BufReader, BufWriter};

    fn ready() -> WorkerFrame {
        WorkerFrame::Ready {
            version: 1,
            host: "desktop".into(),
            user: "person".into(),
        }
    }

    fn callback() -> ControllerFrame {
        ControllerFrame::Callback {
            version: 1,
            target: Zeroizing::new("/?code=x&state=y".into()),
        }
    }

    #[test]
    fn wire_shapes_and_fixed_vocabulary() {
        for value in [
            json!({"type":"ready","version":1,"host":"desktop","user":"person"}),
            json!({"type":"authorize","version":1,"url":"https://provider.test/"}),
            json!({"type":"done","version":1,"outcome":"signed_in"}),
            json!({"type":"done","version":1,"outcome":"already_signed_in"}),
        ] {
            let frame: WorkerFrame = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(serde_json::to_value(frame).unwrap(), value);
        }
        for reason in [
            "desktop_unavailable",
            "status_failed",
            "authorization_denied",
            "callback_port_busy",
            "browser_launch_failed",
            "child_exited_early",
            "callback_relay_failed",
            "protocol_error",
            "invalid_flow",
            "timeout",
            "cancelled",
        ] {
            let value = json!({"version":1,"type":"failed","reason":reason});
            let frame: WorkerFrame = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(serde_json::to_value(frame).unwrap(), value);
        }
        for (outcome, name) in [
            (Outcome::SignedIn, "signed_in"),
            (Outcome::AlreadySignedIn, "already_signed_in"),
        ] {
            assert_eq!(
                serde_json::to_value(OutcomeOutput { outcome }).unwrap(),
                json!({"outcome":name})
            );
        }
        for seconds in [1, DEFAULT_TIMEOUT_SECS, 900] {
            let value = json!({"type":"start","version":1,"argv":["agy","login"],"timeout_seconds":seconds,"authorization_origin":null});
            let frame: ControllerFrame = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(serde_json::to_value(frame).unwrap(), value);
        }
        assert_eq!(
            serde_json::to_value(callback()).unwrap(),
            json!({"type":"callback","version":1,"target":"/?code=x&state=y"})
        );
    }

    #[test]
    fn direct_deserialization_cannot_skip_version_checks() {
        let worker = r#"{"type":"failed","version":2,"reason":"timeout"}"#;
        let controller = r#"{"type":"callback","version":2,"target":"/"}"#;
        assert!(WorkerFrame::deserialize(&mut serde_json::Deserializer::from_str(worker)).is_err());
        assert!(
            ControllerFrame::deserialize(&mut serde_json::Deserializer::from_str(controller))
                .is_err()
        );
    }

    #[test]
    fn invalid_fields_versions_and_categories_do_not_escape() {
        for raw in [
            r#"["ready",1,"desktop","user"]"#,
            r#"{"type":0,"version":1,"host":"desktop","user":"person"}"#,
            r#"{"type":"failed","reason":"timeout"}"#,
            r#"{"version":2,"type":"done","outcome":"signed_in"}"#,
            r#"{"version":"1","type":"done","outcome":"signed_in"}"#,
            r#"{"version":1,"type":"failed","reason":"CANARY"}"#,
            r#"{"version":1,"type":"failed","reason":{"timeout":null}}"#,
            r#"{"version":1,"type":"done","outcome":"CANARY"}"#,
            r#"{"version":1,"type":"done","outcome":{"signed_in":null}}"#,
            r#"{"version":1,"type":"authorize","url":"a","CANARY":"b"}"#,
            r#"{"version":1,"type":"authorize","url":"a","url":"b"}"#,
            r#"{"version":1,"type":"ready","type":"authorize","url":"a"}"#,
            r#"{"version":1,"type":"ready","host":"a\u0000","user":"b"}"#,
            r#"{"version":1,"type":"CANARY"}"#,
            r#"{"version":1,"type":"callback","target":"/"}"#,
        ] {
            let e = serde_json::from_str::<WorkerFrame>(raw).err().unwrap();
            assert!(e.to_string().starts_with(INVALID_FRAME) && !e.to_string().contains("CANARY"));
        }
        for raw in [
            r#"["callback",1,"/"]"#,
            r#"{"type":"callback","target":"/"}"#,
            r#"{"type":"callback","target":"/","version":0}"#,
            r#"{"type":"callback","target":"/","version":1,"version":1}"#,
            r#"{"type":"callback","version":1,"target":"\u0000"}"#,
            r#"{"type":"callback","version":1,"target":"/","CANARY":"x"}"#,
            r#"{"type":"start","version":1,"argv":[],"timeout_seconds":300}"#,
            r#"{"type":"start","version":1,"argv":["x","a\u0000"],"timeout_seconds":300}"#,
            r#"{"type":"start","version":1,"argv":["x"],"timeout_seconds":0}"#,
            r#"{"type":"start","version":1,"argv":["x"],"timeout_seconds":901}"#,
            r#"{"type":"start","version":1,"argv":["x"],"timeout_seconds":1,"extra":null}"#,
            r#"{"type":"start","version":1,"argv":["x"],"timeout_seconds":1,"authorization_origin":"a\u0000"}"#,
        ] {
            let e = serde_json::from_str::<ControllerFrame>(raw).err().unwrap();
            assert!(!e.to_string().contains("CANARY"));
        }
    }

    #[tokio::test]
    async fn framed_io_flushes_and_consumes_only_one_line() {
        let mut writer = BufWriter::new(Vec::new());
        write_frame(&mut writer, &ready()).await.unwrap();
        assert_eq!(writer.get_ref().last(), Some(&b'\n'));
        write_frame(&mut writer, &callback()).await.unwrap();
        let mut reader = BufReader::with_capacity(3, writer.get_ref().as_slice());
        assert!(
            matches!(read_bounded_line(&mut reader).await.unwrap(), Some(WorkerFrame::Ready { host, user, .. }) if host=="desktop" && user=="person")
        );
        assert!(
            matches!(read_bounded_line(&mut reader).await.unwrap(), Some(ControllerFrame::Callback { target, .. }) if *target=="/?code=x&state=y")
        );
        assert!(
            read_bounded_line::<_, WorkerFrame>(&mut reader)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn terminal_frame_requires_clean_eof() {
        let terminal = b"{\"version\":1,\"type\":\"done\",\"outcome\":\"signed_in\"}\n";
        for extra in [b"".as_slice(), b"\n", b"CANARY", terminal] {
            let input = [terminal.as_slice(), extra].concat();
            let mut reader = input.as_slice();
            let mut state = replay("RSAC").unwrap();
            let result: Result<()> = async {
                while let Some(frame) = read_bounded_line(&mut reader).await? {
                    state.on_worker(&frame)?;
                }
                state.finish()
            }
            .await;
            if extra.is_empty() {
                result.unwrap();
            } else {
                assert_eq!(result.unwrap_err().to_string(), INVALID_FRAME);
            }
        }
    }

    #[tokio::test]
    async fn malformed_ndjson_is_fatal_and_sanitized() {
        let raw = serde_json::to_string(&ready()).unwrap();
        for suffix in ["", "CANARY\n", "{}\n", "\0\n", "\r \n"] {
            let bytes = format!("{raw}{suffix}");
            let err = read_bounded_line::<_, WorkerFrame>(&mut bytes.as_bytes())
                .await
                .err()
                .unwrap();
            assert_eq!(err.to_string(), INVALID_FRAME);
        }
        for mut bytes in [b"\n".as_slice(), b"\xff\n", b"{\"CANARY\":\n", b"\0\n"] {
            assert!(
                read_bounded_line::<_, WorkerFrame>(&mut bytes)
                    .await
                    .is_err()
            );
        }
        let crlf = format!("{raw}\r\n");
        assert!(matches!(
            read_bounded_line(&mut crlf.as_bytes()).await,
            Ok(Some(WorkerFrame::Ready { .. }))
        ));
    }

    #[tokio::test]
    async fn cap_applies_before_decode_and_before_transport_writes() {
        struct NeverDecode;
        impl<'de> Deserialize<'de> for NeverDecode {
            fn deserialize<D: Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
                panic!("oversized frame reached deserialization")
            }
        }
        let mut oversized = vec![0xff; MAX_FRAME_BYTES + 1];
        oversized.push(b'\n');
        for capacity in [1024, MAX_FRAME_BYTES + 2] {
            let mut reader = BufReader::with_capacity(capacity, oversized.as_slice());
            assert!(
                read_bounded_line::<_, NeverDecode>(&mut reader)
                    .await
                    .is_err()
            );
        }
        let authorize = |n| WorkerFrame::Authorize {
            version: 1,
            url: Zeroizing::new("x".repeat(n)),
        };
        let max = MAX_FRAME_BYTES - serde_json::to_vec(&authorize(0)).unwrap().len();
        let mut buf = Vec::new();
        assert!(write_frame(&mut buf, &authorize(max + 1)).await.is_err());
        assert!(
            write_frame(
                &mut buf,
                &WorkerFrame::Failed {
                    version: 2,
                    reason: FailureReason::Timeout
                }
            )
            .await
            .is_err()
        );
        assert!(buf.is_empty());
        write_frame(&mut buf, &authorize(max)).await.unwrap();
        assert_eq!(buf.len(), MAX_FRAME_BYTES + 1);
        let mut reader = BufReader::with_capacity(1024, buf.as_slice());
        assert!(
            matches!(read_bounded_line(&mut reader).await.unwrap(), Some(WorkerFrame::Authorize { url,.. }) if url.len()==max)
        );
    }

    #[test]
    fn command_document_is_bounded_and_preserves_argv() {
        let mut input = br#"["/bin/tool","two words","","$HOME"]"#.to_vec();
        input.resize(MAX_FRAME_BYTES, b' ');
        assert_eq!(
            parse_command_argv_json(&input).unwrap(),
            ["/bin/tool", "two words", "", "$HOME"]
        );
        input.push(b'\n');
        for raw in [
            input.as_slice(),
            b"",
            b"[",
            b"[]",
            b"null",
            b"{}",
            b"[1]",
            br#"[""]"#,
            br#"["a",null]"#,
            br#"["a",false]"#,
            br#"["a","CANARY\u0000"]"#,
            b"[\"a\0\"]",
            b"[\"a\xff\"]",
            b"[\"a\"]\n[\"b\"]",
            b"[\"a\"] CANARY",
        ] {
            let err = parse_command_argv_json(raw).unwrap_err();
            assert_eq!(err.to_string(), "invalid login command JSON");
        }
    }

    // R ready, S agy start, G generic start, V positive status, A authorize,
    // C callback, D signed in, I already signed in, F failure.
    fn replay(events: &str) -> Result<ProtocolState> {
        let mut state = ProtocolState::default();
        for event in events.chars() {
            match event {
                'R' => state.on_worker(&ready())?,
                'S' | 'G' => state.on_controller(&ControllerFrame::Start {
                    version: 1,
                    argv: if event == 'S' {
                        vec!["agy".into(), "login".into()]
                    } else {
                        vec!["tool".into()]
                    },
                    timeout_seconds: 300,
                    authorization_origin: (event == 'G').then(|| "https://provider.test".into()),
                })?,
                'V' => state.confirm_agy_signed_in()?,
                'A' => state.on_worker(&WorkerFrame::Authorize {
                    version: 1,
                    url: Zeroizing::new("https://provider.test".into()),
                })?,
                'C' => state.on_controller(&callback())?,
                'D' | 'I' => state.on_worker(&WorkerFrame::Done {
                    version: 1,
                    outcome: if event == 'D' {
                        Outcome::SignedIn
                    } else {
                        Outcome::AlreadySignedIn
                    },
                })?,
                'F' => state.on_worker(&WorkerFrame::Failed {
                    version: 1,
                    reason: FailureReason::Cancelled,
                })?,
                _ => unreachable!(),
            }
        }
        Ok(state)
    }

    #[test]
    fn only_legal_transitions_and_terminal_eof_are_accepted() {
        for (prefix, next) in [
            ("", "R"),
            ("R", "SG"),
            ("RS", "VAF"),
            ("RG", "AF"),
            ("RSV", "IF"),
            ("RSA", "CF"),
            ("RGA", "CF"),
            ("RSAC", "DF"),
            ("RGAC", "DF"),
            ("RSVI", ""),
            ("RSACD", ""),
            ("RGACD", ""),
            ("RSF", ""),
            ("RGAF", ""),
            ("RSACF", ""),
        ] {
            assert_eq!(
                replay(prefix).unwrap().finish().is_ok(),
                next.is_empty(),
                "EOF: {prefix}"
            );
            for event in "RSGVACDIF".chars() {
                let path = format!("{prefix}{event}");
                assert_eq!(replay(&path).is_ok(), next.contains(event), "{path}");
            }
        }
        let mut state = replay("RSVI").unwrap();
        assert!(state.on_worker(&ready()).is_err());
        assert!(state.finish().is_err());
    }
}
