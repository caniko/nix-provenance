use super::{Failure, Result};
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::num::NonZeroU16;
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAX_BYTES: usize = 64 * 1024;
const MAX_PASSWORD: usize = 4096;

#[derive(Args)]
pub(super) struct EncryptedInput {
    #[arg(long)]
    encrypted_file: PathBuf,
    #[arg(long, required = true, value_name = "PATH")]
    identity: Vec<PathBuf>,
}

#[derive(Args)]
pub(super) struct Enroll {
    #[command(flatten)]
    transport: TransportOptions,
    #[arg(long, value_name = "AGE_OR_SSH_ED25519_RECIPIENT")]
    recipient: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub(super) enum Security {
    Ssl,
    Starttls,
}

#[derive(Args, Default, Deserialize, Serialize)]
pub(super) struct TransportOptions {
    #[arg(long)]
    pub imap_host: Option<String>,
    #[arg(long)]
    pub imap_port: Option<NonZeroU16>,
    #[arg(long, value_enum)]
    pub imap_security: Option<Security>,
    #[arg(long)]
    pub imap_user: Option<String>,
    #[arg(long)]
    pub imap_folder: Option<String>,
    #[arg(long)]
    pub smtp_host: Option<String>,
    #[arg(long)]
    pub smtp_port: Option<NonZeroU16>,
    #[arg(long, value_enum)]
    pub smtp_security: Option<Security>,
    #[arg(long)]
    pub smtp_user: Option<String>,
    #[arg(long, action = clap::ArgAction::Set)]
    pub strict_tls: Option<bool>,
}

impl TransportOptions {
    pub fn apply(&mut self, other: Self) {
        self.imap_host = other.imap_host.or(self.imap_host.take());
        self.imap_port = other.imap_port.or(self.imap_port);
        self.imap_security = other.imap_security.or(self.imap_security);
        self.imap_user = other.imap_user.or(self.imap_user.take());
        self.imap_folder = other.imap_folder.or(self.imap_folder.take());
        self.smtp_host = other.smtp_host.or(self.smtp_host.take());
        self.smtp_port = other.smtp_port.or(self.smtp_port);
        self.smtp_security = other.smtp_security.or(self.smtp_security);
        self.smtp_user = other.smtp_user.or(self.smtp_user.take());
        self.strict_tls = other.strict_tls.or(self.strict_tls);
    }

    pub fn validate(&self) -> Result<()> {
        for host in [&self.imap_host, &self.smtp_host].into_iter().flatten() {
            if !valid_domain(host) && host.parse::<std::net::IpAddr>().is_err() {
                return Err(Failure::invalid("Invalid IMAP or SMTP hostname"));
            }
        }
        for value in [&self.imap_user, &self.imap_folder, &self.smtp_user]
            .into_iter()
            .flatten()
        {
            if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
                return Err(Failure::invalid("Invalid IMAP or SMTP username or folder"));
            }
        }
        Ok(())
    }
}

#[derive(Serialize)]
pub(super) struct Account {
    pub email: String,
    pub password: Zeroizing<String>,
    pub smtp_password: Option<Zeroizing<String>>,
    pub display_name: Option<String>,
    #[serde(flatten)]
    pub transport: TransportOptions,
}

#[derive(Deserialize)]
struct AccountInput<P> {
    email: String,
    password: P,
    smtp_password: Option<P>,
    display_name: Option<String>,
    #[serde(flatten)]
    transport: TransportOptions,
}

impl<P> AccountInput<P> {
    fn with_passwords(
        self,
        mut decode: impl FnMut(P) -> Option<Zeroizing<String>>,
    ) -> Option<Account> {
        Some(Account {
            email: self.email,
            password: decode(self.password)?,
            smtp_password: match self.smtp_password {
                Some(password) => Some(decode(password)?),
                None => None,
            },
            display_name: self.display_name,
            transport: self.transport,
        })
    }
}

fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn valid_email(email: &str) -> bool {
    email.len() <= 254
        && email.split_once('@').is_some_and(|(local, domain)| {
            local.len() <= 64
                && local.split('.').all(|part| {
                    !part.is_empty()
                        && part.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b)
                        })
                })
                && valid_domain(domain)
        })
}

fn valid_password(password: &str) -> bool {
    !password.is_empty() && password.len() <= MAX_PASSWORD && !password.contains(['\0', '\n', '\r'])
}

impl Account {
    fn validate(&self) -> Result<()> {
        if !valid_email(&self.email) {
            return Err(Failure::invalid("Invalid mailbox email address"));
        }
        if !valid_password(&self.password)
            || self
                .smtp_password
                .as_ref()
                .is_some_and(|password| !valid_password(password))
        {
            return Err(Failure::invalid("Invalid mailbox password"));
        }
        if self
            .display_name
            .as_ref()
            .is_some_and(|name| name.len() > 256 || name.chars().any(char::is_control))
        {
            return Err(Failure::invalid("Invalid Delta Chat display name"));
        }
        self.transport.validate()
    }

    pub(super) fn parse(plaintext: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(plaintext)
            .map_err(|_| Failure::invalid("Account document must be UTF-8"))?;
        let account = if text.trim_start().starts_with('{') {
            let invalid = Failure::invalid("Invalid Delta Chat account JSON");
            let input: AccountInput<&RawValue> = serde_json::from_str(text).map_err(|_| invalid)?;
            input
                .with_passwords(|raw| secret::json_string(raw.get()))
                .ok_or(invalid)?
        } else {
            let invalid = Failure::invalid("Invalid Delta Chat account TOML");
            let mut redacted = secret::toml_passwords(text).ok_or(invalid)?;
            let input: AccountInput<usize> = toml::from_str(&redacted.text).map_err(|_| invalid)?;
            input
                .with_passwords(|index| redacted.passwords.get_mut(index)?.take())
                .ok_or(invalid)?
        };
        account.validate()?;
        Ok(account)
    }

    pub fn decrypt(input: &EncryptedInput) -> Result<Self> {
        let ciphertext = read_file(&input.encrypted_file, false)?;
        let decryptor = age::Decryptor::new_buffered(Cursor::new(&ciphertext[..]))
            .map_err(|_| Failure::invalid("Invalid encrypted account document"))?;
        if decryptor.is_scrypt() {
            return Err(Failure::invalid(
                "Account must be encrypted to home identities, not a passphrase",
            ));
        }
        let mut identities: Vec<Box<dyn age::Identity>> = Vec::new();
        for path in &input.identity {
            let bytes = read_file(path, true)?;
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| Failure::invalid("Invalid private age identity"))?;
            if text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----") {
                let identity = age::ssh::Identity::from_buffer(Cursor::new(&bytes[..]), None)
                    .map_err(|_| Failure::invalid("Invalid private SSH identity"))?;
                if !matches!(identity, age::ssh::Identity::Unencrypted(_))
                    || !matches!(
                        age::ssh::Recipient::try_from(identity.clone()),
                        Ok(age::ssh::Recipient::SshEd25519(..))
                    )
                {
                    return Err(Failure::invalid(
                        "Expected an unencrypted SSH-ed25519 identity",
                    ));
                }
                identities.push(Box::new(identity));
            } else {
                for line in text
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty() && !line.starts_with('#'))
                {
                    let identity: age::x25519::Identity = line
                        .parse()
                        .map_err(|_| Failure::invalid("Invalid X25519 home identity"))?;
                    identities.push(Box::new(identity));
                }
            }
        }
        let reader = decryptor
            .decrypt(identities.iter().map(|identity| identity.as_ref()))
            .map_err(|_| {
                Failure::invalid("Cannot decrypt account with the declared home identities")
            })?;
        let plaintext = bounded(reader)?;
        Self::parse(&plaintext)
    }
}

fn bounded(input: impl Read) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_BYTES + 1));
    input
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::invalid("Cannot read or authenticate account input"))?;
    if bytes.len() > MAX_BYTES {
        return Err(Failure::invalid("Account input exceeds its size limit"));
    }
    Ok(bytes)
}

fn read_file(path: &Path, identity: bool) -> Result<Zeroizing<Vec<u8>>> {
    let flags = libc::O_NONBLOCK | if identity { libc::O_NOFOLLOW } else { 0 };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .map_err(|_| Failure::invalid("Encrypted account or private identity is unavailable"))?;
    let metadata = file
        .metadata()
        .map_err(|_| Failure::invalid("Cannot inspect account input"))?;
    // SAFETY: geteuid has no arguments or preconditions.
    if !metadata.is_file()
        || identity
            && (metadata.mode() & 0o077 != 0 || metadata.uid() != unsafe { libc::geteuid() })
    {
        return Err(Failure::invalid(
            "Account input must be a regular file and identities must be private",
        ));
    }
    bounded(file)
}

fn enrollment_output(stdout: RawFd, encrypted: bool) -> Result<File> {
    // SAFETY: fcntl duplicates an open descriptor or returns an error.
    let fd = unsafe { libc::fcntl(stdout, libc::F_DUPFD_CLOEXEC, 3) };
    if fd < 0 {
        return Err(Failure::invalid("Cannot open enrollment output"));
    }
    // SAFETY: the successful duplication returned a fresh descriptor we own.
    let output = unsafe { File::from_raw_fd(fd) };
    let metadata = output
        .metadata()
        .map_err(|_| Failure::invalid("Cannot inspect enrollment output"))?;
    let allowed = match metadata.mode() & libc::S_IFMT {
        libc::S_IFIFO => {
            encrypted
                || std::fs::read_link(format!("/proc/self/fd/{fd}"))
                    .is_ok_and(|path| path.as_os_str().as_encoded_bytes().starts_with(b"pipe:["))
        }
        libc::S_IFSOCK => encrypted,
        // SAFETY: geteuid has no arguments or preconditions.
        libc::S_IFREG => {
            metadata.mode() & 0o077 == 0 && metadata.uid() == unsafe { libc::geteuid() }
        }
        _ => false,
    };
    if !allowed {
        return Err(Failure::invalid(
            "Enrollment requires a private file or pipe (anonymous for plaintext); socket output requires --recipient",
        ));
    }
    Ok(output)
}

fn prompt_line(tty: &mut BufReader<File>, prompt: &str) -> Result<String> {
    let failed = |_| Failure::invalid("Cannot read enrollment input from the controlling terminal");
    tty.get_mut().write_all(prompt.as_bytes()).map_err(failed)?;
    let mut line = String::new();
    if tty.take(1024).read_line(&mut line).map_err(failed)? == 0 || !line.ends_with('\n') {
        return Err(Failure::invalid("Missing or oversized enrollment input"));
    }
    Ok(line.trim_end_matches(['\n', '\r']).to_owned())
}

fn prompt_password(
    prompt: &str,
    confirmation: &str,
    optional: bool,
) -> Result<Option<Zeroizing<String>>> {
    let read = |prompt| {
        rpassword::prompt_password(prompt)
            .map(Zeroizing::new)
            .map_err(|_| {
                Failure::invalid("Cannot read a hidden password from the controlling terminal")
            })
    };
    let first = read(prompt)?;
    if optional && first.is_empty() {
        return Ok(None);
    }
    if !valid_password(&first) {
        return Err(Failure::invalid("Invalid mailbox password"));
    }
    if first != read(confirmation)? {
        return Err(Failure::invalid("Password confirmation does not match"));
    }
    Ok(Some(first))
}

fn write_document(mut output: impl Write, account: &Account) -> Result<()> {
    let failed = Failure::invalid("Cannot write enrollment output");
    serde_json::to_writer(&mut output, account).map_err(|_| failed)?;
    output.write_all(b"\n").map_err(|_| failed)
}

pub(super) fn enroll(args: Enroll) -> Result<()> {
    args.transport.validate()?;
    let mut recipients: Vec<Box<dyn age::Recipient>> = Vec::new();
    for value in args.recipient {
        if let Ok(recipient) = value.parse::<age::x25519::Recipient>() {
            recipients.push(Box::new(recipient));
        } else if let Ok(recipient @ age::ssh::Recipient::SshEd25519(..)) =
            value.parse::<age::ssh::Recipient>()
        {
            recipients.push(Box::new(recipient));
        } else {
            return Err(Failure::invalid("Invalid X25519 or SSH-ed25519 recipient"));
        }
    }
    let mut stdout = enrollment_output(libc::STDOUT_FILENO, !recipients.is_empty())?;
    let mut tty = BufReader::new(
        OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|_| Failure::invalid("Enrollment requires a controlling terminal"))?,
    );
    let email = prompt_line(&mut tty, "Mailbox email: ")?;
    if !valid_email(&email) {
        return Err(Failure::invalid("Invalid mailbox email address"));
    }
    let name = prompt_line(&mut tty, "Delta Chat display name (optional): ")?;
    let password = prompt_password("Mailbox password: ", "Confirm mailbox password: ", false)?
        .ok_or(Failure::invalid("Missing mailbox password"))?;
    let account = Account {
        email,
        password,
        smtp_password: prompt_password(
            "Separate SMTP password (optional): ",
            "Confirm SMTP password: ",
            true,
        )?,
        display_name: (!name.is_empty()).then_some(name),
        transport: args.transport,
    };
    account.validate()?;
    if recipients.is_empty() {
        write_document(&mut stdout, &account)?;
    } else {
        let failed = |_| Failure::invalid("Cannot encrypt enrollment output");
        let encryptor =
            age::Encryptor::with_recipients(recipients.iter().map(|recipient| recipient.as_ref()))
                .map_err(failed)?;
        let mut writer = encryptor
            .wrap_output(&mut stdout)
            .map_err(|_| Failure::invalid("Cannot start encrypted output"))?;
        write_document(&mut writer, &account)?;
        writer
            .finish()
            .map_err(|_| Failure::invalid("Cannot finish encrypted output"))?;
    }
    stdout
        .flush()
        .map_err(|_| Failure::invalid("Cannot flush enrollment output"))
}

pub(super) mod secret {
    use toml_parser::Source;
    use toml_parser::decoder::StringBuilder;
    use toml_parser::parser::{EventKind, RecursionGuard, parse_document};
    use zeroize::{Zeroize, Zeroizing};

    fn hex_quad(input: &mut &str) -> Option<u16> {
        let digits = input.get(..4)?;
        if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        *input = &input[4..];
        u16::from_str_radix(digits, 16).ok()
    }

    pub(crate) fn json_string(raw: &str) -> Option<Zeroizing<String>> {
        let mut rest = raw.strip_prefix('"')?.strip_suffix('"')?;
        // JSON string decoding cannot grow the UTF-8 byte count.
        let mut decoded = Zeroizing::new(String::with_capacity(rest.len()));
        loop {
            let (literal, escape) = rest
                .split_once('\\')
                .map_or((rest, None), |(literal, escape)| (literal, Some(escape)));
            if literal.bytes().any(|byte| byte < b' ' || byte == b'"') {
                return None;
            }
            decoded.push_str(literal);
            let Some(escape) = escape else {
                return Some(decoded);
            };
            rest = escape.get(1..)?;
            decoded.push(match escape.as_bytes()[0] {
                b'"' => '"',
                b'\\' => '\\',
                b'/' => '/',
                b'b' => '\u{8}',
                b'f' => '\u{c}',
                b'n' => '\n',
                b'r' => '\r',
                b't' => '\t',
                b'u' => match hex_quad(&mut rest)? {
                    high @ 0xd800..=0xdbff => {
                        rest = rest.strip_prefix("\\u")?;
                        let low @ 0xdc00..=0xdfff = hex_quad(&mut rest)? else {
                            return None;
                        };
                        char::from_u32(
                            0x10000 + ((u32::from(high) - 0xd800) << 10) + u32::from(low) - 0xdc00,
                        )?
                    }
                    code => char::from_u32(code.into())?,
                },
                _ => return None,
            });
        }
    }

    struct SecretString(Zeroizing<String>);

    impl<'s> StringBuilder<'s> for SecretString {
        fn clear(&mut self) {
            self.0.zeroize();
        }

        fn push_str(&mut self, value: &'s str) -> bool {
            self.0.push_str(value);
            true
        }

        fn push_char(&mut self, value: char) -> bool {
            self.0.push(value);
            true
        }
    }

    pub(super) struct RedactedToml {
        pub text: String,
        pub passwords: [Option<Zeroizing<String>>; 2],
    }

    pub(super) fn toml_passwords(text: &str) -> Option<RedactedToml> {
        use EventKind::*;

        // Lex/parse spans without decoding values. Only the redacted document
        // reaches serde's TOML deserializer.
        let source = Source::new(text);
        let mut events = Vec::new();
        let mut error = None;
        parse_document(
            &source.lex().into_vec(),
            &mut RecursionGuard::new(&mut events, 80),
            &mut error,
        );
        if error.is_some() {
            return None;
        }
        let mut redacted = RedactedToml {
            text: String::with_capacity(text.len()),
            passwords: [None, None],
        };
        let mut copied = 0;
        let mut depth = 0usize;
        let mut at_key = true;
        let mut events = events.into_iter().filter(|e| e.kind() != Whitespace);
        while let Some(event) = events.next() {
            match event.kind() {
                StdTableOpen | ArrayTableOpen => break, // Subsequent keys belong to a table.
                InlineTableOpen | ArrayOpen => depth += 1,
                InlineTableClose | ArrayClose => depth -= 1,
                Newline if depth == 0 => at_key = true,
                SimpleKey if at_key && depth == 0 => {
                    at_key = false;
                    let mut key = String::new();
                    source.get(event)?.decode_key(&mut key, &mut error);
                    if error.is_some() {
                        return None;
                    }
                    let (index, replacement) = match key.as_str() {
                        "password" => (0, "0"),
                        "smtp_password" => (1, "1"),
                        _ => continue,
                    };
                    if events.next()?.kind() != KeyValSep || redacted.passwords[index].is_some() {
                        return None;
                    }
                    let value = events.next()?;
                    if value.kind() != Scalar || value.encoding().is_none() {
                        return None;
                    }
                    let raw = source.get(value)?;
                    // TOML escapes and line continuations never expand past the token length.
                    let mut password =
                        SecretString(Zeroizing::new(String::with_capacity(raw.len())));
                    let _ = raw.decode_scalar(&mut password, &mut error);
                    if error.is_some() {
                        return None;
                    }
                    redacted.passwords[index] = Some(password.0);
                    redacted.text.push_str(&text[copied..value.span().start()]);
                    redacted.text.push_str(replacement);
                    copied = value.span().end();
                }
                _ => {}
            }
        }
        redacted.text.push_str(&text[copied..]);
        Some(redacted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_json_and_toml_and_validates_field_values() {
        let json = br#"{"email":"a.b+chat@example.test","password":"a\tb","imap_port":993,"imap_security":"ssl"}"#;
        let toml = b"email = 'a.b+chat@example.test'\npassword = \"a\\tb\"\nimap_port = 993\nimap_security = 'ssl'\n";
        for document in [json.as_slice(), toml.as_slice()] {
            let Ok(account) = Account::parse(document) else {
                panic!("account document rejected")
            };
            assert_eq!(account.transport.imap_port.map(NonZeroU16::get), Some(993));
            assert!(account.password.as_str() == "a\tb");
        }
        assert!(Account::parse(br#"{"email":"a@bad..test","password":"test"}"#).is_err());
        assert!(Account::parse(br#"{"email":"a@host.test","password":""}"#).is_err());
        assert!(Account::parse(br#"{"email":"a@host.test","password":"no\nline"}"#).is_err());
        assert!(
            Account::parse(br#"{"email":"a@host.test","password":"test","smtp_port":0}"#).is_err()
        );
        assert!(
            Account::parse(
                br#"{"email":"a@host.test","password":"test","imap_host":"imaps://host.test"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn decodes_escaped_json_and_toml_password_fields() {
        let json = br#"{"email":"a@example.test","pass\u0077ord":"q\"\\\u03bb\uD83D\uDE80","smtp_password":"s\\\""}"#;
        let toml = br#"
email = 'a@example.test'
"pass\u0077ord" = "q\"\\\u03bb\U0001F680"
smtp_password = 's\"'
"#;
        for document in [json.as_slice(), toml.as_slice()] {
            let account = Account::parse(document)
                .ok()
                .expect("valid escaped passwords");
            assert!(account.password.as_str() == "q\"\\λ🚀");
            assert!(account.smtp_password.as_deref().map(String::as_str) == Some("s\\\""));
        }
        assert!(Account::parse(br#"{"email":"a@example.test","password":"\uD83D"}"#).is_err());
        assert!(Account::parse(b"email = 'a@example.test'\npassword = 0\n").is_err());
    }

    #[test]
    fn unix_socket_requires_encryption() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;

        let (socket, _peer) = UnixStream::pair().unwrap();
        assert!(enrollment_output(socket.as_raw_fd(), false).is_err());
        assert!(enrollment_output(socket.as_raw_fd(), true).is_ok());
    }
}
