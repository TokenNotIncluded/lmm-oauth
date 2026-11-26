//! Native provider for the LMM model catalog and OAuth relay.
mod client;
mod login;
mod models_dev;
mod store;

use client::{Issuer, Result as LmmResult};
use reqwest::{Url, blocking::Client};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};
use store::Account;
use tokio::sync::mpsc::{Receiver, Sender, channel, error::TryRecvError};
use zcalld_plugin_api::{
    GatewayPlugin, GatewayPluginExport, ProviderPlugin, ProviderPluginExport, status,
};
use zplugin::{Error, OwnedResource, ResourceHandler, Result};

const ID: &str = "lmm-oauth";
const MAX_BODY: usize = 16 * 1024 * 1024;
const CHUNK: usize = 16 * 1024;
const PENDING: Error = Error::PluginStatus(3);
const FAILED: Error = Error::PluginStatus(status::PROVIDER_REQUEST_FAILED);
const TRANSPORT: Error = Error::PluginStatus(status::PROVIDER_TRANSPORT_FAILED);
const TIMED_OUT: Error = Error::PluginStatus(status::PROVIDER_TIMED_OUT);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    issuer: String,
    accounts_dir: PathBuf,
}

#[derive(Clone)]
struct Config {
    issuer: Issuer,
    accounts_dir: PathBuf,
}

impl Config {
    fn parse(config: &str) -> LmmResult<Self> {
        let file: ConfigFile = serde_json::from_str(config).map_err(|_| "invalid plugin config")?;
        Account::new(&file.accounts_dir, "sample")?;
        Ok(Self {
            issuer: Issuer::parse(&file.issuer)?,
            accounts_dir: file.accounts_dir,
        })
    }
}

#[derive(Default)]
struct Provider(Option<Config>);

impl GatewayPlugin for Provider {
    fn configure(&mut self, config: &str) -> Result<()> {
        ProviderPlugin::configure(self, config)
    }
    fn route(&mut self, _model: &str, _output: &mut [u8]) -> Result<u64> {
        Ok(0)
    }
    fn request(&mut self, _protocol: u32, _input: &[u8], _output: &mut [u8]) -> Result<u64> {
        Ok(0)
    }
    fn observe(&mut self, _status: u32, _elapsed: u64, _input: u64, _output: u64) -> Result<()> {
        Ok(())
    }
}

#[derive(Deserialize)]
struct Envelope {
    provider: String,
    account: Option<String>,
    model: String,
    url: String,
    method: String,
    headers: Map<String, Value>,
    body: String,
    timeout_ms: u64,
    connect_timeout_ms: u64,
}

struct Generation {
    config: Config,
    account: Account,
    model: String,
    url: Url,
    body: Value,
    headers: Map<String, Value>,
    deadline: Instant,
    connect_timeout: Duration,
}

impl Generation {
    fn prepare(config: Config, request: Envelope) -> LmmResult<Self> {
        let account = Account::new(
            &config.accounts_dir,
            request
                .account
                .as_deref()
                .ok_or("a provider account is required")?,
        )?;
        let url = Url::parse(&request.url).map_err(|_| "invalid generation URL")?;
        if url.origin().ascii_serialization() != config.issuer.origin
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || !matches!(
                url.path(),
                "/v1/chat/completions" | "/v1/responses" | "/v1/messages"
            )
            || request.method != "POST"
        {
            return Err("upstream must use an LMM endpoint on the configured issuer");
        }
        if request.body.len() > MAX_BODY {
            return Err("request exceeds the size limit");
        }
        let body: Value =
            serde_json::from_str(&request.body).map_err(|_| "invalid request body")?;
        if body["model"].as_str() != Some(&request.model) || request.model.len() > 4096 {
            return Err("host and request model identities differ");
        }
        let timeout = Duration::from_millis(request.timeout_ms.clamp(1, 3_600_000));
        Ok(Self {
            config,
            account,
            model: request.model,
            url,
            body,
            headers: request.headers,
            deadline: Instant::now() + timeout,
            connect_timeout: Duration::from_millis(request.connect_timeout_ms.clamp(1, 30_000)),
        })
    }

    fn remaining(&self) -> Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|time| !time.is_zero())
            .ok_or(TIMED_OUT)
    }

    fn client(&self) -> Result<Client> {
        client::http_client(
            self.remaining()?.min(Duration::from_secs(25)),
            self.connect_timeout,
        )
        .map_err(|_| TRANSPORT)
    }

    fn run(mut self, events: &Sender<Result<Event>>) -> Result<()> {
        let auth = self
            .account
            .usable(&self.config.issuer, &self.client()?, self.deadline)
            .map_err(|_| FAILED)?;
        if events.is_closed() {
            return Ok(());
        }
        let catalog = self
            .config
            .issuer
            .catalog(&self.client()?, &auth)
            .map_err(|_| FAILED)?;
        let route = catalog
            .route(&self.model, self.url.path())
            .map_err(|_| FAILED)?;
        self.body["model"] = route.upstream_model.clone().into();
        route.restrict_output_tokens(self.url.path(), &mut self.body);
        if events.is_closed() {
            return Ok(());
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| TRANSPORT)?;
        runtime.block_on(async {
            tokio::select! {
                biased;
                () = events.closed() => Ok(()),
                result = self.relay(events, &auth.access, &route.group_id) => result,
            }
        })
    }

    async fn relay(self, events: &Sender<Result<Event>>, access: &str, group: &str) -> Result<()> {
        let http = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .retry(reqwest::retry::never())
            .timeout(self.remaining()?)
            .connect_timeout(self.connect_timeout)
            .build()
            .map_err(|_| TRANSPORT)?;
        let mut outbound = http
            .post(self.url)
            .bearer_auth(access)
            .header("x-lmm-group", group)
            .header("content-type", "application/json");
        for (name, value) in &self.headers {
            if let Some(value) = value.as_str()
                && value.len() < 1024
                && matches!(
                    name.to_ascii_lowercase().as_str(),
                    "accept" | "anthropic-version" | "anthropic-beta"
                )
            {
                outbound = outbound.header(name, value);
            }
        }
        let body = serde_json::to_vec(&self.body).map_err(|_| FAILED)?;
        let mut response = outbound.body(body).send().await.map_err(transport_error)?;
        if response.status().is_redirection() {
            return Err(TRANSPORT);
        }
        let mut headers = Map::new();
        for header in ["content-type", "retry-after", "request-id", "x-request-id"] {
            if let Some(value) = response
                .headers()
                .get(header)
                .and_then(|value| value.to_str().ok())
                && value.len() < 1024
                && value.bytes().all(|byte| byte >= 32 && byte != 127)
            {
                headers.insert(header.into(), value.into());
            }
        }
        let head = serde_json::to_vec(
            &json!({ "status": response.status().as_u16(), "headers": headers }),
        )
        .map_err(|_| TRANSPORT)?;
        if events.send(Ok(Event::Head(head))).await.is_err() {
            return Ok(());
        }
        while let Some(bytes) = response.chunk().await.map_err(transport_error)? {
            for chunk in bytes.chunks(CHUNK) {
                if events.send(Ok(Event::Body(chunk.to_vec()))).await.is_err() {
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

fn transport_error(error: reqwest::Error) -> Error {
    if error.is_timeout() {
        TIMED_OUT
    } else {
        TRANSPORT
    }
}

impl ProviderPlugin for Provider {
    fn configure(&mut self, config: &str) -> Result<()> {
        self.0 = Some(Config::parse(config).map_err(|_| Error::InvalidArgument)?);
        Ok(())
    }

    fn fetch(&mut self, request: &[u8]) -> Result<OwnedResource> {
        if request.len() > (6 * MAX_BODY + 16_384) {
            return Err(Error::InvalidArgument);
        }
        let envelope =
            serde_json::from_slice::<Envelope>(request).map_err(|_| Error::InvalidArgument)?;
        if envelope.provider != ID {
            return Err(Error::Unsupported);
        }
        let generation =
            Generation::prepare(self.0.clone().ok_or(Error::InvalidArgument)?, envelope)
                .map_err(|_| Error::InvalidArgument)?;
        let (events, rx) = channel(2);
        std::thread::Builder::new()
            .name(ID.into())
            .spawn(move || {
                if let Err(error) = generation.run(&events) {
                    let _ = events.blocking_send(Err(error));
                }
            })
            .map_err(|_| TRANSPORT)?;
        OwnedResource::new(Stream {
            rx: Some(rx),
            head: None,
            bytes: Vec::new(),
            offset: 0,
        })
    }
}

enum Event {
    Head(Vec<u8>),
    Body(Vec<u8>),
}

struct Stream {
    rx: Option<Receiver<Result<Event>>>,
    head: Option<Vec<u8>>,
    bytes: Vec<u8>,
    offset: usize,
}

impl Stream {
    fn event(&mut self) -> Result<Option<Event>> {
        match self.rx.as_mut().map(Receiver::try_recv) {
            Some(Ok(event)) => event.map(Some),
            Some(Err(TryRecvError::Empty)) => Err(PENDING),
            None | Some(Err(TryRecvError::Disconnected)) => Ok(None),
        }
    }
}

impl ResourceHandler for Stream {
    const ID: &'static str = "dev.zcalld.provider-stream";
    const VERSION: u32 = 1;

    fn call(&mut self, operation: u32, _input: &[u8], output: &mut [u8]) -> Result<usize> {
        match operation {
            1 => {
                if self.head.is_none() {
                    let Some(Event::Head(head)) = self.event()? else {
                        return Err(TRANSPORT);
                    };
                    self.head = Some(head);
                }
                let head = self.head.as_deref().ok_or(TRANSPORT)?;
                if head.len() > output.len() {
                    return Err(Error::BufferTooSmall);
                }
                output[..head.len()].copy_from_slice(head);
                Ok(head.len())
            }
            2 => {
                if output.is_empty() {
                    return Ok(0);
                }
                if self.offset == self.bytes.len() {
                    match self.event()? {
                        Some(Event::Body(bytes)) => {
                            self.bytes = bytes;
                            self.offset = 0;
                        }
                        Some(Event::Head(_)) => return Err(TRANSPORT),
                        None => return Ok(0),
                    }
                }
                let count = output.len().min(self.bytes.len() - self.offset);
                output[..count].copy_from_slice(&self.bytes[self.offset..self.offset + count]);
                self.offset += count;
                Ok(count)
            }
            3 => {
                self.rx.take();
                Ok(0)
            }
            _ => Err(Error::Unsupported),
        }
    }
}

fn create() -> Result<Provider> {
    Ok(Provider::default())
}

zplugin::export_interfaces!(
    version = (0, 1, 1), unload = pinned;
    GatewayPluginExport<Provider> => create,
    ProviderPluginExport<Provider> => create,
);

/// Execute the native account management command.
pub fn cli(arguments: impl IntoIterator<Item = String>) -> LmmResult<()> {
    use std::{io::Write, path::Path};
    let arguments: Vec<_> = arguments.into_iter().collect();
    let [subcommand, accounts_dir, account, remainder @ ..] = arguments.as_slice() else {
        return Err("usage: lmm-oauth login|catalog|logout <accounts-dir> <account> [issuer]");
    };
    if remainder.len() > 1 {
        return Err("usage: lmm-oauth login|catalog|logout <accounts-dir> <account> [issuer]");
    }
    let issuer = Issuer::parse(
        remainder
            .first()
            .map_or(client::DEFAULT_ISSUER, String::as_str),
    )?;
    let account = Account::new(Path::new(accounts_dir), account)?;
    let http = client::http_client(Duration::from_secs(30), Duration::from_secs(10))?;
    match subcommand.as_str() {
        "login" => login::run(&issuer, &http, &account),
        "catalog" => {
            let auth = account.usable(&issuer, &http, Instant::now() + Duration::from_secs(30))?;
            let mut catalog = issuer.catalog(&http, &auth)?;
            let references = models_dev::ReferenceCatalog::fetch();
            models_dev::enrich(&mut catalog.models, references.as_ref());
            let mut stdout = std::io::stdout().lock();
            serde_json::to_writer_pretty(&mut stdout, &catalog)
                .map_err(|_| "could not print catalog")?;
            stdout
                .write_all(b"\n")
                .map_err(|_| "could not print catalog")
        }
        "logout" => account.logout(&issuer, &http),
        _ => Err("usage: lmm-oauth login|catalog|logout <accounts-dir> <account> [issuer]"),
    }
}
