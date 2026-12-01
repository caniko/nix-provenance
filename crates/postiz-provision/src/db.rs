//! Local PostgreSQL queries for gathering (and populating if empty) Postiz
//! Organization API keys without leaking values into PostgreSQL or systemd logs.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result, bail};
use rand::RngCore;
use zeroize::Zeroizing;

/// Keep statements (which can touch `apiKey`) out of PostgreSQL logs even when
/// slow or failing.
const NO_STATEMENT_LOG: &str = "SET log_min_error_statement = 'panic';\n\
     SET log_statement = 'none';\n\
     SET log_min_duration_statement = -1;\n\
     SET log_min_duration_sample = -1;\n\
     SET log_transaction_sample_rate = 0;\n";

pub struct OrgApiKey {
    pub org_id: String,
    pub api_key: Option<Zeroizing<String>>,
}

pub struct Psql {
    pub runuser: PathBuf,
    pub psql: PathBuf,
    pub database: String,
}

/// Escape a validated string as a PostgreSQL single-quoted literal.
pub fn sql_literal(value: &str) -> Result<String> {
    if value.contains('\0') {
        bail!("SQL literal cannot contain NUL byte");
    }
    Ok(format!("'{}'", value.replace('\'', "''")))
}

/// Build the SQL query to locate the target active Postiz Organization and its
/// current `apiKey`.
pub fn find_org_sql(organization: Option<&str>, owner_email: Option<&str>) -> Result<String> {
    let mut joins = String::new();
    let mut clauses = vec![String::from(r#"o."deletedAt" IS NULL"#)];

    if let Some(org_name) = organization {
        clauses.push(format!(r#"o."name" = {}"#, sql_literal(org_name)?));
    }
    if let Some(email) = owner_email {
        joins.push_str(
            r#" JOIN "UserOrganization" uo ON uo."organizationId" = o."id" AND uo."disabled" = false AND uo."role" IN ('SUPERADMIN', 'ADMIN')"#,
        );
        joins.push_str(r#" JOIN "User" u ON u."id" = uo."userId" AND u."deletedAt" IS NULL"#);
        clauses.push(format!(
            r#"lower(u."email") = lower({})"#,
            sql_literal(email)?
        ));
    }

    Ok(format!(
        r#"SELECT o."id" || chr(9) || COALESCE(o."apiKey", '') FROM "Organization" o{joins} WHERE {} ORDER BY o."createdAt" ASC, o."id" ASC LIMIT 1;"#,
        clauses.join(" AND ")
    ))
}

/// Build an atomic SQL statement that populates `"Organization"."apiKey"` only
/// when it is currently NULL, empty, or starts with `pos_` (reserved by Postiz's
/// `PublicAuthMiddleware` for OAuth app tokens).
pub fn populate_api_key_sql(org_id: &str, generated_hex: &str) -> Result<String> {
    Ok(format!(
        r#"UPDATE "Organization" SET "apiKey" = {}, "updatedAt" = NOW() WHERE "id" = {} AND "deletedAt" IS NULL AND ("apiKey" IS NULL OR "apiKey" = '' OR "apiKey" LIKE 'pos_%') RETURNING "apiKey";"#,
        sql_literal(generated_hex)?,
        sql_literal(org_id)?
    ))
}

/// Generate a 256-bit CSPRNG hex API key (64 lowercase hex characters; never
/// starts with `pos_`).
pub fn generate_api_key() -> Zeroizing<String> {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let mut out = Zeroizing::new(String::with_capacity(64));
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut *out, "{b:02x}");
    }
    out
}

/// Reduce psql stderr to SQLSTATE codes only so neither statements nor row
/// values can ever reach the journal.
pub fn sqlstate_summary(stderr: &str) -> String {
    let codes: Vec<&str> = stderr
        .lines()
        .filter_map(|l| l.strip_prefix("ERROR:").map(str::trim))
        .filter(|c| c.len() == 5 && c.chars().all(|ch| ch.is_ascii_alphanumeric()))
        .collect();
    if codes.is_empty() {
        "no SQLSTATE".to_owned()
    } else {
        format!("SQLSTATE {}", codes.join(","))
    }
}

pub fn parse_org_row(stdout: &str) -> Option<OrgApiKey> {
    let line = stdout.lines().find(|l| !l.trim().is_empty())?;
    let (org_id, raw_key) = line.split_once('\t')?;
    let org_id = org_id.trim();
    if org_id.is_empty() {
        return None;
    }
    let key = raw_key.trim();
    let api_key = if key.is_empty() {
        None
    } else {
        Some(Zeroizing::new(key.to_owned()))
    };
    Some(OrgApiKey {
        org_id: org_id.to_owned(),
        api_key,
    })
}

impl Psql {
    /// Run `sql` as the local `postgres` superuser (peer auth) and return stdout.
    pub fn run(&self, sql: &str) -> Result<Zeroizing<String>> {
        let mut child = Command::new(&self.runuser)
            .args(["-u", "postgres", "--"])
            .arg(&self.psql)
            .args(["-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1"])
            .args(["-v", "VERBOSITY=sqlstate", "-v", "SHOW_CONTEXT=never", "-d"])
            .arg(&self.database)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("spawning psql")?;
        child
            .stdin
            .take()
            .context("psql stdin")?
            .write_all(format!("{NO_STATEMENT_LOG}{sql}\n").as_bytes())?;
        let out = child.wait_with_output()?;
        if !out.status.success() {
            bail!(
                "psql failed with {}: {}",
                out.status,
                sqlstate_summary(&String::from_utf8_lossy(&out.stderr))
            );
        }
        Ok(Zeroizing::new(
            String::from_utf8_lossy(&out.stdout).into_owned(),
        ))
    }

    /// Find the target active Postiz Organization and ensure it has a valid
    /// non-`pos_` Public API key. Returns `Ok(None)` if no matching org exists.
    pub fn gather_or_populate_api_key(
        &self,
        organization: Option<&str>,
        owner_email: Option<&str>,
    ) -> Result<Option<Zeroizing<String>>> {
        let query = find_org_sql(organization, owner_email)?;
        let out = self.run(&query)?;
        let Some(row) = parse_org_row(&out) else {
            return Ok(None);
        };
        if let Some(key) = row.api_key
            && !key.starts_with("pos_")
        {
            return Ok(Some(key));
        }

        let candidate = generate_api_key();
        let update_sql = populate_api_key_sql(&row.org_id, &candidate)?;
        let updated = self.run(&update_sql)?;
        if let Some(line) = updated.lines().map(str::trim).find(|l| !l.is_empty()) {
            return Ok(Some(Zeroizing::new(line.to_owned())));
        }

        // Another writer populated apiKey concurrently; re-read.
        let reread = self.run(&query)?;
        let Some(reread_row) = parse_org_row(&reread) else {
            return Ok(None);
        };
        let key = reread_row
            .api_key
            .filter(|k| !k.starts_with("pos_"))
            .context("organization apiKey remained empty or invalid after update")?;
        Ok(Some(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_org_sql_handles_filters_and_quotes() {
        let sql = find_org_sql(Some("Can's Studio"), Some("can@example.test")).unwrap();
        assert!(sql.contains(r#"o."name" = 'Can''s Studio'"#));
        assert!(sql.contains(r#"lower(u."email") = lower('can@example.test')"#));
        assert!(sql.contains(r#"uo."role" IN ('SUPERADMIN', 'ADMIN')"#));
    }

    #[test]
    fn find_org_sql_without_filters_picks_earliest_active() {
        let sql = find_org_sql(None, None).unwrap();
        assert!(sql.contains(r#"WHERE o."deletedAt" IS NULL ORDER BY o."createdAt" ASC"#));
        assert!(!sql.contains("JOIN"));
    }

    #[test]
    fn generated_key_is_64_hex_and_not_pos_prefix() {
        let key = generate_api_key();
        assert_eq!(key.len(), 64);
        assert!(key.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(!key.starts_with("pos_"));
    }

    #[test]
    fn parse_org_row_handles_empty_and_present_key() {
        let with_key = parse_org_row("org-1\tabc123\n").unwrap();
        assert_eq!(with_key.org_id, "org-1");
        assert_eq!(
            with_key.api_key.as_deref().map(String::as_str),
            Some("abc123")
        );

        let empty_key = parse_org_row("org-2\t\n").unwrap();
        assert_eq!(empty_key.org_id, "org-2");
        assert!(empty_key.api_key.is_none());

        assert!(parse_org_row("\n").is_none());
    }

    #[test]
    fn sqlstate_summary_strips_detail() {
        let stderr = "ERROR:  42P01\nDETAIL: secret-value\n";
        assert_eq!(sqlstate_summary(stderr), "SQLSTATE 42P01");
    }
}
