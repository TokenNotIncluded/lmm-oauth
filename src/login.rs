use super::{
    client::{self, Issuer, Result},
    store::Account,
};
use reqwest::{Url, blocking::Client};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

const CALLBACK: &str = "/oauth/lmm/callback";

pub(crate) fn run(issuer: &Issuer, http: &Client, account: &Account) -> Result<()> {
    issuer.discovery(http)?;
    account.create_dir()?;
    let verifier = client::random_secret()?;
    let state = client::random_secret()?;
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|_| "could not bind loopback authorization callback")?;
    listener
        .set_nonblocking(true)
        .map_err(|_| "could not configure loopback authorization callback")?;
    let authority = listener
        .local_addr()
        .map_err(|_| "could not inspect authorization callback")?
        .to_string();
    let callback = format!("http://{authority}{CALLBACK}");
    let mut url = Url::parse(&format!("{}/authorize", issuer.resource))
        .map_err(|_| "invalid authorization endpoint")?;
    url.query_pairs_mut().extend_pairs([
        ("client_id", client::CLIENT_ID),
        ("response_type", "code"),
        ("redirect_uri", &callback),
        ("scope", &client::SCOPES.join(" ")),
        ("resource", &issuer.resource),
        ("code_challenge", &client::challenge(&verifier)),
        ("code_challenge_method", "S256"),
        ("state", &state),
    ]);
    println!("Open this URL in your browser to authorize LMM (expires in three minutes):\n{url}");
    let deadline = Instant::now() + Duration::from_secs(180);
    let code = loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err("LMM authorization timed out");
        };
        match listener.accept() {
            Ok((mut stream, peer)) if peer.ip().is_loopback() => {
                let outcome = handle(
                    &mut stream,
                    &authority,
                    &issuer.origin,
                    &state,
                    remaining.min(Duration::from_secs(3)),
                );
                let (status, body) = match &outcome {
                    Ok(Outcome::Authorized(_)) => {
                        ("200 OK", "Authorization received. Return to lmm-oauth.")
                    }
                    Ok(Outcome::Denied) => ("200 OK", "Authorization denied. Return to lmm-oauth."),
                    Err(_) => (
                        "400 Bad Request",
                        "Unverified callback. The login is still waiting in lmm-oauth.",
                    ),
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                match outcome {
                    Ok(Outcome::Authorized(code)) => break code,
                    Ok(Outcome::Denied) => return Err("LMM authorization was denied"),
                    Err(_) => {}
                }
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20))
            }
            Err(_) => return Err("loopback authorization callback failed"),
        }
    };
    drop(listener);
    let credential = issuer.token(
        http,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("code_verifier", &verifier),
            ("redirect_uri", &callback),
        ],
        None,
    )?;
    account.install(&credential)?;
    println!("Authorized the local LMM account.");
    Ok(())
}

enum Outcome {
    Authorized(String),
    Denied,
}

fn handle(
    stream: &mut TcpStream,
    authority: &str,
    issuer: &str,
    state: &str,
    timeout: Duration,
) -> Result<Outcome> {
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|_| "could not configure callback")?;
    let deadline = Instant::now() + timeout;
    let mut header = Vec::with_capacity(4096);
    let mut buffer = [0; 1024];
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|time| !time.is_zero())
            .ok_or("callback header timed out")?;
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|_| "could not configure callback")?;
        let count = stream
            .read(&mut buffer)
            .map_err(|_| "could not read callback")?;
        if count == 0 || header.len() + count > 8192 {
            return Err("invalid callback header");
        }
        header.extend_from_slice(&buffer[..count]);
        if let Some(end) = header.windows(4).position(|window| window == b"\r\n\r\n") {
            let head =
                std::str::from_utf8(&header[..end]).map_err(|_| "invalid callback header")?;
            return validate(head, authority, issuer, state);
        }
    }
}

fn validate(head: &str, authority: &str, issuer: &str, state: &str) -> Result<Outcome> {
    let mut lines = head.split("\r\n");
    let line = lines.next().ok_or("missing callback request")?;
    let mut parts = line.split(' ');
    let (Some("GET"), Some(target), Some("HTTP/1.1"), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("invalid callback request");
    };
    let host: Vec<_> = lines
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("host").then_some(value.trim())
        })
        .collect();
    if host.as_slice() != [authority]
        || target.split('?').next() != Some(CALLBACK)
        || target.contains('#')
    {
        return Err("invalid callback host or path");
    }
    let url =
        Url::parse(&format!("http://{authority}{target}")).map_err(|_| "invalid callback URL")?;
    if url.path() != CALLBACK {
        return Err("invalid callback path");
    }
    let mut query = std::collections::BTreeMap::new();
    for (key, value) in url.query_pairs() {
        if !matches!(
            key.as_ref(),
            "state" | "iss" | "code" | "error" | "error_description" | "error_uri"
        ) || query.insert(key, value).is_some()
        {
            return Err("invalid callback parameter");
        }
    }
    let returned_state = query.get("state").ok_or("callback state is missing")?;
    if !bool::from(returned_state.as_bytes().ct_eq(state.as_bytes()))
        || query.get("iss").map(|issuer| issuer.as_ref()) != Some(issuer)
    {
        return Err("callback issuer or state mismatch");
    }
    let valid_token = |value: &str, limit| {
        !value.is_empty()
            && value.len() <= limit
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._~-".contains(&byte))
    };
    match (query.get("code"), query.get("error")) {
        (Some(code), None) if query.len() == 3 && valid_token(code, 4096) => {
            Ok(Outcome::Authorized(code.to_string()))
        }
        (None, Some(error)) if valid_token(error, 256) => Ok(Outcome::Denied),
        _ => Err("invalid callback authorization result"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callback_matches_exact_issuer_host_state_and_parameters() {
        const HOST: &str = "127.0.0.1:12345";
        const ISSUER: &str = "https://api.lmm.best";
        let request = |query: &str| format!("GET {CALLBACK}?{query} HTTP/1.1\r\nHost: {HOST}");
        let result = validate(
            &request("state=example&iss=https%3A%2F%2Fapi.lmm.best&code=local-code"),
            HOST,
            ISSUER,
            "example",
        );
        assert!(matches!(result, Ok(Outcome::Authorized(code)) if code == "local-code"));
        assert!(
            validate(
                &request("state=example&iss=https%3A%2F%2Fapi.lmm.best&code=local-code&code=other"),
                HOST,
                ISSUER,
                "example"
            )
            .is_err()
        );
        assert!(
            validate(
                &request("state=another&iss=https%3A%2F%2Fapi.lmm.best&code=local-code"),
                HOST,
                ISSUER,
                "example"
            )
            .is_err()
        );
    }
}
