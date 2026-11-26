use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{
    Url,
    blocking::{Client, Response},
    redirect,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io::Read,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(crate) const CLIENT_ID: &str = "lmm-zcalld";
pub(crate) const DEFAULT_ISSUER: &str = "https://api.lmm.best";
pub(crate) const RESOURCE_PATH: &str = "/api/oauth2";
pub(crate) const SCOPES: [&str; 4] = [
    "catalog:read",
    "balance:read",
    "usage:read",
    "models:invoke",
];
const MAX_CATALOG_BYTES: usize = 16 * 1024 * 1024;

pub(crate) type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone)]
pub(crate) struct Issuer {
    pub(crate) origin: String,
    pub(crate) resource: String,
}

impl Issuer {
    pub(crate) fn parse(value: &str) -> Result<Self> {
        let url = Url::parse(value).map_err(|_| "invalid issuer URL")?;
        if value.len() > 256
            || url.scheme() != "https"
            || url.domain().is_none()
            || url.origin().ascii_serialization() != value
        {
            return Err("issuer must be a canonical HTTPS origin");
        }
        Ok(Self {
            origin: value.into(),
            resource: format!("{value}{RESOURCE_PATH}"),
        })
    }

    pub(crate) fn discovery(&self, http: &Client) -> Result<()> {
        let server = receive_json(
            http.get(format!(
                "{}/.well-known/oauth-authorization-server",
                self.origin
            ))
            .send(),
            65_536,
        )?;
        let resource = receive_json(
            http.get(format!(
                "{}/.well-known/oauth-protected-resource{RESOURCE_PATH}",
                self.origin
            ))
            .send(),
            65_536,
        )?;
        if server["issuer"].as_str() != Some(&self.origin)
            || server["authorization_endpoint"].as_str()
                != Some(&format!("{}/authorize", self.resource))
            || server["token_endpoint"].as_str() != Some(&format!("{}/token", self.resource))
            || server["revocation_endpoint"].as_str() != Some(&format!("{}/revoke", self.resource))
            || server["authorization_response_iss_parameter_supported"] != true
            || !contains(&server["code_challenge_methods_supported"], "S256")
            || !contains(&server["response_types_supported"], "code")
            || resource["resource"].as_str() != Some(&self.resource)
            || resource["authorization_servers"] != serde_json::json!([self.origin])
        {
            return Err("LMM OAuth metadata does not match the issuer");
        }
        if !contains(&server["lmm_client_ids_supported"], CLIENT_ID) {
            return Err("this LMM issuer has not enabled the lmm-zcalld OAuth client");
        }
        Ok(())
    }

    pub(crate) fn token(
        &self,
        http: &Client,
        fields: &[(&str, &str)],
        previous: Option<&Credential>,
    ) -> Result<Credential> {
        let started = now()?;
        let mut form = vec![("client_id", CLIENT_ID), ("resource", &*self.resource)];
        form.extend_from_slice(fields);
        let body = receive_json(
            http.post(format!("{}/token", self.resource))
                .form(&form)
                .send(),
            65_536,
        )?;
        let token: Token =
            serde_json::from_value(body).map_err(|_| "invalid OAuth token response")?;
        let scope = token
            .scope
            .or_else(|| previous.map(|credential| credential.scope.clone()))
            .ok_or("OAuth token has no granted scope")?;
        let credential = Credential {
            issuer: self.origin.clone(),
            access: token.access_token,
            refresh: token.refresh_token,
            scope,
            expires_at: started
                .checked_add(token.expires_in)
                .ok_or("invalid token expiry")?,
        };
        credential.verify(self)?;
        if token.token_type != "Bearer"
            || !(1..=86_400).contains(&token.expires_in)
            || previous.is_some_and(|old| {
                old.refresh == credential.refresh
                    || !credential
                        .scope
                        .split(' ')
                        .all(|scope| old.scope.split(' ').any(|item| item == scope))
            })
        {
            return Err("invalid OAuth token rotation or scope");
        }
        Ok(credential)
    }

    pub(crate) fn catalog(&self, http: &Client, auth: &Credential) -> Result<Catalog> {
        let body = receive_json(
            http.get(format!("{}/catalog", self.resource))
                .bearer_auth(&auth.access)
                .send(),
            MAX_CATALOG_BYTES,
        )?;
        let catalog: Catalog = serde_json::from_value(body).map_err(|_| "invalid LMM catalog")?;
        catalog.verify(self, auth)?;
        Ok(catalog)
    }
}

pub(crate) fn http_client(timeout: Duration, connect_timeout: Duration) -> Result<Client> {
    Client::builder()
        .https_only(true)
        .redirect(redirect::Policy::none())
        .no_proxy()
        .timeout(timeout)
        .connect_timeout(connect_timeout)
        .retry(reqwest::retry::never())
        .build()
        .map_err(|_| "could not initialize HTTPS client")
}

pub(crate) fn receive_json(response: reqwest::Result<Response>, maximum: usize) -> Result<Value> {
    let response = response.map_err(|_| "LMM HTTPS request failed")?;
    if !response.status().is_success() {
        return Err("LMM rejected the OAuth request");
    }
    let mut bytes = Vec::new();
    response
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "could not read LMM OAuth response")?;
    if bytes.len() > maximum {
        return Err("LMM OAuth response exceeds the size limit");
    }
    serde_json::from_slice(&bytes).map_err(|_| "invalid LMM JSON response")
}

fn contains(value: &Value, wanted: &str) -> bool {
    value
        .as_array()
        .is_some_and(|items| items.iter().any(|item| item.as_str() == Some(wanted)))
}

#[derive(Deserialize)]
struct Token {
    token_type: String,
    access_token: String,
    refresh_token: String,
    expires_in: u64,
    scope: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Credential {
    issuer: String,
    pub(crate) access: String,
    pub(crate) refresh: String,
    scope: String,
    pub(crate) expires_at: u64,
}

impl Credential {
    pub(crate) fn verify(&self, issuer: &Issuer) -> Result<()> {
        if self.issuer != issuer.origin
            || !credential_token(&self.access, "lmm_at_")
            || !credential_token(&self.refresh, "lmm_rt_")
            || self.expires_at == 0
            || self.scope.len() > 16_384
        {
            return Err("invalid LMM credential or issuer mismatch");
        }
        let mut scopes = BTreeSet::new();
        for scope in self.scope.split(' ') {
            if !scopes.insert(scope)
                || !(SCOPES.contains(&scope)
                    || scope.strip_prefix("group:").is_some_and(canonical_group))
            {
                return Err("invalid LMM granted scope");
            }
        }
        if !SCOPES.iter().all(|scope| scopes.contains(scope))
            || !scopes.iter().any(|scope| scope.starts_with("group:"))
        {
            return Err("LMM did not grant the required model scopes");
        }
        Ok(())
    }
}

fn credential_token(value: &str, prefix: &str) -> bool {
    value.len() <= 4096
        && value.strip_prefix(prefix).is_some_and(|suffix| {
            !suffix.is_empty()
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

fn canonical_group(group: &str) -> bool {
    if group.is_empty() || group.len() > 4096 {
        return false;
    }
    URL_SAFE_NO_PAD
        .decode(group)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .is_some_and(|name| {
            !name.is_empty() && name.len() <= 1024 && !name.chars().any(char::is_control)
        })
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Catalog {
    schema_version: u32,
    resource: String,
    pub(crate) models: Vec<Model>,
}

impl Catalog {
    fn verify(&self, issuer: &Issuer, auth: &Credential) -> Result<()> {
        if self.schema_version != 1
            || self.resource != issuer.resource
            || self.models.len() > 20_000
        {
            return Err("LMM catalog does not match its issuer or schema");
        }
        let mut ids = BTreeSet::new();
        for model in &self.models {
            if model.upstream_model.is_empty()
                || model.upstream_model.len() > 1024
                || model.upstream_model.chars().any(char::is_control)
                || !canonical_group(&model.group_id)
                || !auth
                    .scope
                    .split(' ')
                    .any(|scope| scope.strip_prefix("group:") == Some(model.group_id.as_str()))
                || model.id
                    != format!(
                        "lmm:{}:{}",
                        model.group_id,
                        URL_SAFE_NO_PAD.encode(&model.upstream_model)
                    )
                || !ids.insert(model.id.as_str())
            {
                return Err("LMM catalog has an invalid or unauthorized model");
            }
        }
        Ok(())
    }

    pub(crate) fn route(&self, id: &str, path: &str) -> Result<&Model> {
        let api = match path {
            "/v1/chat/completions" => "openai-completions",
            "/v1/responses" => "openai-responses",
            "/v1/messages" => "anthropic-messages",
            _ => return Err("unsupported LMM protocol"),
        };
        self.models
            .iter()
            .find(|model| model.id == id && model.apis.iter().any(|offered| offered == api))
            .ok_or("the LMM catalog does not authorize this model and protocol")
    }
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Model {
    id: String,
    pub(crate) group_id: String,
    pub(crate) upstream_model: String,
    apis: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) metadata: Option<Map<String, Value>>,
}

impl Model {
    pub(crate) fn restrict_output_tokens(&self, path: &str, body: &mut Value) {
        let Some(maximum) = self
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.get("gateway_max_output_tokens"))
            .and_then(Value::as_u64)
            .filter(|number| *number > 0 && u32::try_from(*number).is_ok())
        else {
            return;
        };
        let Some(body) = body.as_object_mut() else {
            return;
        };
        let keys: &[&str] = match path {
            "/v1/chat/completions" => &["max_tokens", "max_completion_tokens"],
            "/v1/responses" => &["max_output_tokens"],
            "/v1/messages" => &["max_tokens"],
            _ => return,
        };
        for key in keys {
            if let Some(value) = body.get_mut(*key)
                && value.as_u64().is_some_and(|current| current > maximum)
            {
                *value = maximum.into();
            }
        }
    }
}

pub(crate) fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| "invalid system clock")
}

pub(crate) fn random_secret() -> Result<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| "secure randomness unavailable")?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub(crate) fn challenge(secret: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(secret.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUP: &str = "Zml4dHVyZQ";

    fn fixture() -> (Issuer, Credential, Catalog) {
        let issuer = Issuer::parse(DEFAULT_ISSUER).unwrap();
        let auth = Credential {
            issuer: issuer.origin.clone(),
            access: "lmm_at_local".into(),
            refresh: "lmm_rt_local".into(),
            scope: format!("{} group:{GROUP}", SCOPES.join(" ")),
            expires_at: 1,
        };
        let catalog = Catalog {
            schema_version: 1,
            resource: issuer.resource.clone(),
            models: vec![Model {
                id: format!("lmm:{GROUP}:{}", URL_SAFE_NO_PAD.encode("upstream")),
                group_id: GROUP.into(),
                upstream_model: "upstream".into(),
                apis: vec!["openai-completions".into()],
                metadata: None,
            }],
        };
        (issuer, auth, catalog)
    }

    #[test]
    fn relay_depends_on_verified_issuer_exact_model_group_and_protocol() {
        let (issuer, auth, mut catalog) = fixture();
        auth.verify(&issuer).unwrap();
        catalog.verify(&issuer, &auth).unwrap();
        let route = catalog
            .route(&catalog.models[0].id, "/v1/chat/completions")
            .unwrap();
        assert_eq!(route.upstream_model, "upstream");
        assert_eq!(route.group_id, GROUP);
        assert!(catalog.route(&route.id, "/v1/responses").is_err());
        assert!(catalog.route("upstream", "/v1/chat/completions").is_err());
        catalog.models[0].group_id = "Y2hhbmdlZA".into();
        assert!(catalog.verify(&issuer, &auth).is_err());
        assert!(
            auth.verify(&Issuer::parse("https://different.invalid").unwrap())
                .is_err()
        );
    }

    #[test]
    fn output_cap_is_applied_only_to_numeric_limits_for_the_selected_protocol() {
        let (_, _, mut catalog) = fixture();
        let model = &mut catalog.models[0];
        model.metadata = serde_json::from_value(serde_json::json!({
            "gateway_max_output_tokens": 500,
        }))
        .unwrap();
        let mut response = serde_json::json!({"max_output_tokens":600,"max_tokens":800});
        model.restrict_output_tokens("/v1/responses", &mut response);
        assert_eq!(
            response,
            serde_json::json!({"max_output_tokens":500,"max_tokens":800})
        );
        let mut chat = serde_json::json!({"max_completion_tokens":400});
        model.restrict_output_tokens("/v1/chat/completions", &mut chat);
        assert_eq!(chat["max_completion_tokens"], 400);
        let mut omitted = serde_json::json!({"model":"upstream"});
        model.restrict_output_tokens("/v1/messages", &mut omitted);
        assert_eq!(omitted, serde_json::json!({"model":"upstream"}));
    }

    #[test]
    fn accepts_only_canonical_https_issuers() {
        for invalid in [
            "http://api.lmm.best",
            "https://api.lmm.best/",
            "https://api.lmm.best/authorize",
            "https://user@api.lmm.best",
            "https://api.lmm.best?other=host",
        ] {
            assert!(Issuer::parse(invalid).is_err(), "{invalid}");
        }
    }
}
