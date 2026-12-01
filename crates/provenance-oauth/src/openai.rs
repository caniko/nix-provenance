//! ChatGPT device authorization, as implemented by upstream Codex/OpenCode/OMP.
//! URLs and client identity are fixed: an input config cannot redirect tokens.
use crate::{Grant, Secret, now};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::blocking::{Client, Response};
use serde::Deserialize;
use std::{
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const ISSUER: &str = "https://auth.openai.com";
const CLIENT: &str = "app_EMoamEEZ73f0CkXaXp7hrann";

pub struct OpenAi {
    client: Client,
}

fn document<T: serde::de::DeserializeOwned>(response: Response) -> Result<T> {
    let status = response.status();
    ensure!(
        status.is_success(),
        "OpenAI authorization request failed (HTTP {})",
        status.as_u16()
    );
    ensure!(
        response.content_length().unwrap_or(0) <= 128 * 1024,
        "OpenAI response exceeds size limit"
    );
    let mut bytes = Zeroizing::new(Vec::new());
    use std::io::Read;
    response
        .take(128 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow::anyhow!("could not read OpenAI response"))?;
    ensure!(
        bytes.len() <= 128 * 1024,
        "OpenAI response exceeds size limit"
    );
    serde_json::from_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("invalid OpenAI authorization response"))
}

#[derive(Deserialize)]
struct Tokens {
    access_token: Secret,
    refresh_token: Option<Secret>,
    expires_in: u64,
    id_token: Option<Secret>,
}

impl OpenAi {
    pub fn new() -> Result<Self> {
        Ok(Self {
            client: Client::builder()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(5))
                .user_agent(concat!("nix-provenance-oauth/", env!("CARGO_PKG_VERSION")))
                .build()?,
        })
    }

    /// The callback displays a device URL/code to the human authorizing the
    /// target. No refresh or access token is emitted through this interface.
    pub fn authorize(&self, prompt: impl FnOnce(&str, &str)) -> Result<Grant> {
        #[derive(Deserialize)]
        struct Device {
            device_auth_id: Secret,
            user_code: String,
            interval: serde_json::Value,
        }
        let device: Device = document(
            self.client
                .post(format!("{ISSUER}/api/accounts/deviceauth/usercode"))
                .json(&serde_json::json!({ "client_id": CLIENT }))
                .send()
                .map_err(|_| anyhow::anyhow!("OpenAI device authorization unavailable"))?,
        )?;
        ensure!(
            !device.device_auth_id.0.is_empty()
                && !device.user_code.is_empty()
                && device.user_code.len() <= 64
                && device
                    .user_code
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "invalid OpenAI device authorization code"
        );
        let seconds = match device.interval {
            serde_json::Value::String(value) => value.parse::<u64>().ok(),
            serde_json::Value::Number(value) => value.as_u64(),
            _ => None,
        }
        .context("OpenAI device response is missing a polling interval")?;
        ensure!(
            (1..=60).contains(&seconds),
            "invalid OpenAI polling interval"
        );
        prompt("https://auth.openai.com/codex/device", &device.user_code);
        let deadline = Instant::now() + Duration::from_secs(15 * 60);
        while Instant::now() + Duration::from_secs(seconds + 3) < deadline {
            thread::sleep(Duration::from_secs(seconds + 3));
            let response = self.client.post(format!("{ISSUER}/api/accounts/deviceauth/token"))
                .json(&serde_json::json!({ "device_auth_id": device.device_auth_id.0, "user_code": device.user_code }))
                .send().map_err(|_| anyhow::anyhow!("OpenAI device polling unavailable"))?;
            if matches!(response.status().as_u16(), 403 | 404) {
                continue;
            }
            #[derive(Deserialize)]
            struct Code {
                authorization_code: Secret,
                code_verifier: Secret,
            }
            let code: Code = document(response)?;
            ensure!(
                !code.authorization_code.0.is_empty() && !code.code_verifier.0.is_empty(),
                "OpenAI device response is missing the authorization code"
            );
            return self.exchange(
                &[
                    ("grant_type", "authorization_code"),
                    ("client_id", CLIENT),
                    ("code", &code.authorization_code.0),
                    ("code_verifier", &code.code_verifier.0),
                    (
                        "redirect_uri",
                        "https://auth.openai.com/deviceauth/callback",
                    ),
                ],
                None,
            );
        }
        bail!("OpenAI device authorization timed out")
    }

    pub fn refresh(&self, previous: &Grant) -> Result<Grant> {
        self.refresh_with_timeout(previous, Duration::from_secs(5))
    }

    pub fn refresh_with_timeout(&self, previous: &Grant, timeout: Duration) -> Result<Grant> {
        ensure!(
            previous.opencode.is_none(),
            "openai/opencode grants are refreshed only by OpenCode"
        );
        self.refresh_with_timeout_for_proxy(previous, timeout)
    }

    pub fn refresh_with_timeout_for_proxy(
        &self,
        previous: &Grant,
        timeout: Duration,
    ) -> Result<Grant> {
        self.exchange_with_timeout(
            &[
                ("grant_type", "refresh_token"),
                ("client_id", CLIENT),
                ("refresh_token", &previous.refresh_token.0),
            ],
            Some(previous),
            timeout,
        )
    }

    fn exchange(&self, fields: &[(&str, &str)], previous: Option<&Grant>) -> Result<Grant> {
        self.exchange_with_timeout(fields, previous, Duration::from_secs(5))
    }

    fn exchange_with_timeout(
        &self,
        fields: &[(&str, &str)],
        previous: Option<&Grant>,
        timeout: Duration,
    ) -> Result<Grant> {
        let tokens: Tokens = document(
            self.client
                .post(format!("{ISSUER}/oauth/token"))
                .form(fields)
                .timeout(timeout)
                .send()
                .map_err(|_| {
                    anyhow::anyhow!("OpenAI token exchange failed; its outcome may be uncertain")
                })?,
        )?;
        into_grant(tokens, previous, now()?)
    }
}

fn into_grant(tokens: Tokens, previous: Option<&Grant>, now: u64) -> Result<Grant> {
    // These claims are metadata from a token received over authenticated TLS,
    // not a JWT signature-verification or user-authentication boundary.
    let workspace = account(&tokens.access_token.0)
        .or_else(|| tokens.id_token.as_ref().and_then(|token| account(&token.0)));
    let (account_id, opencode) = if let Some((previous, mut opencode)) =
        previous.and_then(|grant| Some((grant, grant.opencode.clone()?)))
    {
        let next_workspace = workspace
            .filter(|id| {
                !id.is_empty() && id.len() <= 256 && id.bytes().all(|b| b.is_ascii_graphic())
            })
            .context("OpenAI refresh token response is missing a valid ChatGPT workspace ID")?;
        if let Some(prev_workspace) =
            account(&previous.access_token.0).or_else(|| opencode.account_id().map(str::to_owned))
        {
            ensure!(
                next_workspace == prev_workspace,
                "refresh changed the authorized ChatGPT workspace"
            );
        }
        // OpenCode binds the grant to the credential entry, not the workspace.
        opencode.set_account_id(&next_workspace);
        let prev_user =
            user(&previous.access_token.0).or_else(|| opencode.user_id().map(str::to_owned));
        let next_user = user(&tokens.access_token.0)
            .or_else(|| tokens.id_token.as_ref().and_then(|token| user(&token.0)));
        if let Some(prev) = prev_user {
            ensure!(
                next_user.as_deref() == Some(prev.as_str()),
                "refresh changed the authorized ChatGPT user"
            );
        }
        if let Some(id) = next_user {
            opencode.set_user_id(&id);
        }
        (previous.account_id.clone(), Some(opencode))
    } else {
        let account_id = workspace
            .or_else(|| previous.map(|grant| grant.account_id.clone()))
            .context("OpenAI token is missing its ChatGPT account ID")?;
        (account_id, None)
    };
    let refresh_token = tokens
        .refresh_token
        .or_else(|| previous.map(|grant| grant.refresh_token.clone()))
        .context("OpenAI enrollment is missing a refresh token")?;
    let expires_at = tokens
        .expires_in
        .checked_mul(1000)
        .and_then(|ttl| now.checked_add(ttl))
        .context("invalid OpenAI token expiry")?;
    ensure!(
        tokens.expires_in > 60,
        "OpenAI access token expires too soon"
    );
    let grant = Grant {
        access_token: tokens.access_token,
        refresh_token,
        expires_at,
        account_id,
        client: None,
        project_id: None,
        scopes: None,
        opencode,
    };
    grant.validate()?;
    Ok(grant)
}

fn jwt_claims(token: &str) -> Option<serde_json::Value> {
    let payload = token.split('.').nth(1)?;
    let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(payload).ok()?);
    serde_json::from_slice(&bytes).ok()
}

pub(crate) fn account(token: &str) -> Option<String> {
    jwt_claims(token)?
        .get("https://api.openai.com/auth")?
        .get("chatgpt_account_id")?
        .as_str()
        .map(str::to_owned)
}

pub(crate) fn user(token: &str) -> Option<String> {
    let claims = jwt_claims(token)?;
    let id = claims
        .get("https://api.openai.com/auth")?
        .get("chatgpt_user_id")?
        .as_str()?
        .trim();
    (!id.is_empty()).then(|| id.to_owned())
}

pub(crate) fn jwt_expires_at_ms(token: &str) -> Option<u64> {
    let exp = jwt_claims(token)?.get("exp")?.as_u64()?;
    (exp > 0).then_some(exp)?.checked_mul(1000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Config, Enrollment, Target,
        budget::AccessBudget,
        state::{AccessOptions, Store},
    };

    const CREDENTIAL_ID: &str = "oc-cred-id";
    const WORKSPACE_ID: &str = "ws-a";
    const USER_ID: &str = "user-a";

    fn jwt(claims: serde_json::Value) -> Secret {
        Secret(format!(
            "e30.{}.fixture",
            URL_SAFE_NO_PAD.encode(claims.to_string())
        ))
    }

    fn workspace_token(workspace: &str) -> Secret {
        jwt(serde_json::json!({
            "https://api.openai.com/auth": {"chatgpt_account_id": workspace}
        }))
    }

    fn opencode_grant() -> Grant {
        Grant {
            access_token: workspace_token(WORKSPACE_ID),
            refresh_token: Secret("refresh".into()),
            expires_at: 123,
            account_id: CREDENTIAL_ID.into(),
            client: None,
            project_id: None,
            scopes: None,
            opencode: Some(
                serde_json::from_value(serde_json::json!({
                    "methodID": "chatgpt", "metadata": {"accountId": WORKSPACE_ID}
                }))
                .unwrap(),
            ),
        }
    }

    #[test]
    fn opencode_refresh_checks_workspace_continuity_for_an_opaque_bearer() {
        let mut previous = opencode_grant();
        previous.access_token = Secret("old-opaque".into());
        let tokens = |workspace| Tokens {
            access_token: workspace_token(workspace),
            refresh_token: Some(Secret("rotated".into())),
            expires_in: 3600,
            id_token: Some(workspace_token(WORKSPACE_ID)),
        };
        let error = into_grant(tokens("ws-b"), Some(&previous), 100).unwrap_err();
        assert_eq!(
            error.to_string(),
            "refresh changed the authorized ChatGPT workspace"
        );
        let next = into_grant(tokens(WORKSPACE_ID), Some(&previous), 100).unwrap();
        assert_eq!(next.account_id, CREDENTIAL_ID);
        assert_eq!(next.opencode.unwrap().account_id(), Some(WORKSPACE_ID));
    }

    #[test]
    fn opencode_refresh_requires_a_valid_workspace_claim() {
        let mut previous = opencode_grant();
        let tokens = |id_token| Tokens {
            access_token: Secret("opaque".into()),
            refresh_token: None,
            expires_in: 3600,
            id_token,
        };
        let next = into_grant(
            tokens(Some(workspace_token(WORKSPACE_ID))),
            Some(&previous),
            100,
        )
        .unwrap();
        assert_eq!(next.account_id, CREDENTIAL_ID);
        previous.access_token = Secret("old-opaque".into());
        for id_token in [None, Some(workspace_token(""))] {
            let error = into_grant(tokens(id_token), Some(&previous), 100).unwrap_err();
            assert_eq!(
                error.to_string(),
                "OpenAI refresh token response is missing a valid ChatGPT workspace ID"
            );
        }
        let next = into_grant(
            tokens(Some(workspace_token(WORKSPACE_ID))),
            Some(&previous),
            100,
        )
        .unwrap();
        assert_eq!(next.account_id, CREDENTIAL_ID);
    }

    #[test]
    fn proxy_refresh_rotates_expired_jwt_and_preserves_chatgpt_identity() {
        const NOW: u64 = 2_000;
        let identity_token = |user_id| {
            jwt(serde_json::json!({
                "exp": 1,
                "https://api.openai.com/auth": {
                    "chatgpt_account_id": WORKSPACE_ID, "chatgpt_user_id": user_id
                }
            }))
        };
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            version: 1,
            target: Target {
                host: "host".into(),
                user: "user".into(),
                provider: "openai".into(),
                profile: "opencode".into(),
                account: "work".into(),
                enrollment: None,
            },
            state_directory: dir.path().join("state"),
            recovery_recipients: vec![age::x25519::Identity::generate().to_public().to_string()],
        };
        let mut initial = opencode_grant();
        initial.access_token = identity_token(USER_ID);
        initial.expires_at = NOW + 7_200_000;
        initial.opencode = Some(
            serde_json::from_value(serde_json::json!({
                "methodID": "chatgpt", "metadata": {"other": "preserved"}
            }))
            .unwrap(),
        );
        let store = Store::lock(&config).unwrap();
        store
            .apply(
                &Enrollment {
                    version: 1,
                    target: config.target.clone(),
                    generation: 1,
                    grant: initial,
                },
                true,
            )
            .unwrap();
        let error = store
            .access(|| Ok(NOW), |_| panic!("stock access must not refresh"))
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "openai/opencode grants are refreshed only by OpenCode"
        );
        let next_access = Secret("rotated-opaque".into());
        let tokens = |id_token| Tokens {
            access_token: next_access.clone(),
            refresh_token: Some(Secret("rotated".into())),
            expires_in: 3600,
            id_token,
        };
        let access = store
            .access_with_options(
                || Ok(NOW),
                &AccessBudget::default(),
                &AccessOptions {
                    proxy: true,
                    ..AccessOptions::default()
                },
                |previous, _| {
                    into_grant(tokens(Some(identity_token(USER_ID))), Some(previous), NOW)
                },
            )
            .unwrap();
        assert_eq!(access.account_id, CREDENTIAL_ID);
        assert_eq!(access.chatgpt_account_id.as_deref(), Some(WORKSPACE_ID));
        let json = serde_json::to_value(&access).unwrap();
        assert_eq!(json["accountId"], CREDENTIAL_ID);
        assert_eq!(json["chatgptAccountId"], WORKSPACE_ID);
        assert_eq!(json["chatgptUserId"], USER_ID);
        assert_eq!(access.access_token.0, next_access.0);
        let stored = store.opencode_grant().unwrap();
        stored.validate_for(&config.target).unwrap();
        assert_eq!(stored.account_id, CREDENTIAL_ID);
        assert_eq!(
            serde_json::to_value(&stored.opencode).unwrap(),
            serde_json::json!({
                "methodID": "chatgpt",
                "metadata": {"other": "preserved", "accountId": WORKSPACE_ID, "chatgptUserId": USER_ID}
            })
        );
        for id_token in [identity_token("user-b"), workspace_token(WORKSPACE_ID)] {
            let error = into_grant(tokens(Some(id_token)), Some(&stored), NOW).unwrap_err();
            assert_eq!(
                error.to_string(),
                "refresh changed the authorized ChatGPT user"
            );
        }
        assert_eq!(stored.refresh_token.0, "rotated");
        let status = store.status().unwrap();
        assert_eq!(status["revision"], 1);
        assert_eq!(status["state"], "enrolled");
    }

    #[test]
    fn malformed_response_never_exposes_token_material() {
        let previous = Grant {
            access_token: Secret("access-secret".into()),
            refresh_token: Secret("refresh-secret".into()),
            expires_at: 123,
            account_id: "account".into(),
            client: None,
            project_id: None,
            scopes: None,
            opencode: None,
        };
        let tokens = Tokens {
            access_token: Secret("next-access-secret".into()),
            refresh_token: None,
            expires_in: u64::MAX,
            id_token: None,
        };
        let error = into_grant(tokens, Some(&previous), 100)
            .unwrap_err()
            .to_string();
        assert_eq!(error, "invalid OpenAI token expiry");
        assert!(!format!("{previous:?}").contains("refresh-secret"));
    }

    #[test]
    fn refresh_may_retain_refresh_token_but_enrollment_cannot_invent_one() {
        let previous = Grant {
            access_token: Secret("old".into()),
            refresh_token: Secret("refresh".into()),
            expires_at: 123,
            account_id: "account".into(),
            client: None,
            project_id: None,
            scopes: None,
            opencode: None,
        };
        let tokens = || Tokens {
            access_token: Secret("next".into()),
            refresh_token: None,
            expires_in: 3600,
            id_token: None,
        };
        let next = into_grant(tokens(), Some(&previous), 100).unwrap();
        assert_eq!(next.refresh_token.0, "refresh");
        assert_eq!(next.expires_at, 3_600_100);
        assert!(into_grant(tokens(), None, 100).is_err());
    }
}
