// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

use std::{
    collections::VecDeque,
    fmt::Display,
    fs::{File, OpenOptions, create_dir_all},
    io::{self, BufWriter, ErrorKind},
    iter, mem,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs as _},
    num::NonZeroUsize,
    path::PathBuf,
    pin::{Pin, pin},
    process::exit,
    time::Instant,
};

use clap::Parser;

#[derive(Clone, Debug)]
struct EchConfig(Vec<u8>);

impl std::str::FromStr for EchConfig {
    type Err = hex::FromHexError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        hex::decode(s).map(EchConfig)
    }
}
use futures::{
    FutureExt as _, TryFutureExt as _,
    future::{Either, select},
};
use http::Uri as Url;
use neqo_common::{Datagram, Role, event::Provider, qlog::Qlog};
use neqo_http3::Header;
use neqo_transport::{
    AppError, CloseReason, ConnectionId, ConnectionParameters, OutputBatch, Version,
};
use neqo_udp::RecvBuf;
use nss::{
    Cipher, ResumptionToken,
    constants::{TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256},
    init,
};
use rustc_hash::FxHashMap as HashMap;
use thiserror::Error;
use tokio::time::Sleep;
use tracing::{debug, error, info, warn};

use crate::{SharedArgs, contained_path, now, report_stats};

mod http09;
mod http3;
mod token_store;

pub(crate) use token_store::TokenStore;

const BUFWRITER_BUFFER_SIZE: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum Error {
    #[error("argument error: {0}")]
    Argument(&'static str),
    #[error(transparent)]
    Http3(#[from] neqo_http3::Error),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Qlog(#[from] qlog::Error),
    #[error(transparent)]
    Transport(#[from] neqo_transport::Error),
    #[error("application error: {0}")]
    Application(AppError),
    #[error(transparent)]
    Crypto(#[from] nss::Error),
    #[error("token store {}: {}", .0.display(), .1)]
    TokenStore(PathBuf, Box<Self>),
}

impl From<CloseReason> for Error {
    fn from(err: CloseReason) -> Self {
        match err {
            CloseReason::Transport(e) => Self::Transport(e),
            CloseReason::Application(e) => Self::Application(e),
        }
    }
}

type Res<T> = Result<T, Error>;

#[derive(Clone, Debug, Parser)]
#[command(author, version, about, long_about = None)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Not a good use of that lint."
)]
pub struct Args {
    #[command(flatten)]
    shared: SharedArgs,

    urls: Vec<Url>,

    #[arg(short = 'm', default_value = "GET")]
    method: String,

    #[arg(name = "header", short = 'H', long)]
    headers: Vec<Header>,

    #[arg(name = "download-in-series", long)]
    /// Download resources in series using separate connections.
    download_in_series: bool,

    #[arg(name = "concurrency", long, default_value = "100")]
    /// The maximum number of requests to have outstanding at one time.
    concurrency: usize,

    #[arg(name = "output-read-data", long)]
    /// Output received data to stdout
    output_read_data: bool,

    #[arg(name = "output-dir", long)]
    /// Save contents of fetched URLs to a directory
    output_dir: Option<PathBuf>,

    #[arg(short = 'r', long, hide = true)]
    /// Client attempts to resume by making multiple connections to servers.
    /// Requires that 2 or more URLs are listed for each server.
    /// Use this for 0-RTT: the stack always attempts 0-RTT on resumption.
    resume: bool,

    #[arg(long)]
    /// Load resumption tokens from this file on start; on exit, save the unused and newly received
    /// ones. Enables plaintext resumption tokens, so the file holds resumption secrets
    /// unencrypted.
    token_store: Option<PathBuf>,

    #[arg(name = "key-update", long, hide = true)]
    /// Attempt to initiate a key update immediately after confirming the connection.
    key_update: bool,

    #[arg(name = "ech", long)]
    /// Enable encrypted client hello (ECH).
    /// This takes an encoded ECH configuration in hexadecimal format.
    ech: Option<EchConfig>,

    #[arg(name = "ipv4-only", short = '4', long)]
    /// Connect only over IPv4
    ipv4_only: bool,

    #[arg(name = "ipv6-only", short = '6', long)]
    /// Connect only over IPv6
    ipv6_only: bool,

    /// The test that this client will run. Currently, we only support "upload".
    #[arg(name = "test", long)]
    test: Option<String>,

    /// The request size that will be used for upload test.
    #[arg(name = "upload-size", long, default_value = "100")]
    upload_size: usize,

    /// The length of the local connection ID.
    #[arg(name = "cid-length", short = 'l', long, default_value = "0",
          value_parser = clap::value_parser!(u8).range(..=20))]
    cid_len: u8,
}

impl Args {
    #[must_use]
    #[cfg(any(test, feature = "bench"))]
    #[expect(
        clippy::missing_panics_doc,
        clippy::unwrap_used,
        reason = "This is example code."
    )]
    pub fn new(
        server_addr: Option<SocketAddr>,
        num_requests: usize,
        upload_size: usize,
        download_size: usize,
    ) -> Self {
        let addr =
            server_addr.map_or_else(|| "[::1]:12345".into(), |a| format!("[::1]:{}", a.port()));
        Self {
            shared: SharedArgs::default(),
            urls: iter::repeat_n(
                format!("http://{addr}/{download_size}")
                    .parse::<Url>()
                    .unwrap(),
                num_requests,
            )
            .collect(),
            method: if upload_size == 0 {
                "GET".into()
            } else {
                "POST".into()
            },
            headers: vec![],
            download_in_series: false,
            concurrency: 100,
            output_read_data: false,
            output_dir: Some("/dev/null".into()),
            resume: false,
            token_store: None,
            key_update: false,
            ech: None,
            ipv4_only: false,
            ipv6_only: false,
            test: None,
            upload_size,
            cid_len: 0,
        }
    }

    fn get_ciphers(&self) -> Vec<Cipher> {
        self.shared
            .ciphers
            .iter()
            .filter_map(|c| match c.as_str() {
                "TLS_AES_128_GCM_SHA256" => Some(TLS_AES_128_GCM_SHA256),
                "TLS_AES_256_GCM_SHA384" => Some(TLS_AES_256_GCM_SHA384),
                "TLS_CHACHA20_POLY1305_SHA256" => Some(TLS_CHACHA20_POLY1305_SHA256),
                _ => None,
            })
            .collect::<Vec<_>>()
    }

    fn connection_parameters(&self, alpn: &str) -> ConnectionParameters {
        self.shared
            .quic_parameters
            .get(alpn)
            .plaintext_resumption_export(self.token_store.is_some())
    }

    const fn needs_resumption_tokens(&self) -> bool {
        self.resume || self.token_store.is_some()
    }

    fn update_for_tests(&mut self) {
        let Some(testcase) = self.shared.qns_test.as_ref() else {
            return;
        };

        if self.key_update {
            error!("internal option key_update set by user");
            exit(127)
        }

        if self.resume {
            error!("internal option resume set by user");
            exit(127)
        }

        // Only use v1 for most QNS tests.
        self.shared.quic_parameters.quic_version = vec![Version::Version1];
        // This is the default for all tests except http3.
        self.shared.alpn = String::from("hq-interop");
        // Wireshark can't reassemble sliced CRYPTO frames, which causes tests to fail.
        // So let's turn that off by default, and only enable for some known-good QNS tests.
        self.shared.quic_parameters.no_sni_slicing = true;
        match testcase.as_str() {
            "http3" => {
                self.shared.quic_parameters.no_sni_slicing = false;
                self.shared.alpn = String::from("h3");
                if let Some(testcase) = &self.test {
                    if testcase.as_str() != "upload" {
                        error!("Unsupported test case: {testcase}");
                        exit(127)
                    }

                    self.method = String::from("POST");
                }
            }
            "handshake" | "transfer" | "retry" | "ecn" => {}
            "resumption" => {
                if self.urls.len() < 2 {
                    error!("Warning: resumption test won't work without >1 URL");
                    exit(127);
                }
                self.resume = true;
            }
            "zerortt" => {
                if self.urls.len() < 2 {
                    error!("Warning: zerortt test won't work without >1 URL");
                    exit(127);
                }
                self.shared.quic_parameters.no_sni_slicing = false;
                self.resume = true;
                // PMTUD probes inflate what we sent in 1-RTT, causing QNS to fail the test.
                self.shared.quic_parameters.no_pmtud = true;
                // If we pace, we might get the initial server flight before sending sufficient
                // 0-RTT data to pass the QNS check. So let's burst.
                self.shared.quic_parameters.no_pacing = true;
            }
            "multiconnect" => {
                self.download_in_series = true;
            }
            "chacha20" => {
                self.shared.ciphers.clear();
                self.shared
                    .ciphers
                    .extend_from_slice(&[String::from("TLS_CHACHA20_POLY1305_SHA256")]);
            }
            "keyupdate" => {
                self.key_update = true;
            }
            "v2" => {
                self.shared.quic_parameters.no_sni_slicing = false;
                // Use default version set for this test (which allows compatible vneg.)
                self.shared.quic_parameters.quic_version.clear();
            }
            _ => exit(127),
        }
    }

    #[cfg(any(test, feature = "bench"))]
    pub fn set_qlog_dir(&mut self, dir: PathBuf) {
        self.shared.qlog_dir = Some(dir);
    }

    #[cfg(test)]
    pub fn set_token_store(&mut self, path: PathBuf) {
        self.token_store = Some(path);
    }

    #[cfg(test)]
    pub fn set_stats_file(&mut self, path: PathBuf) {
        self.shared.stats_file = Some(path);
    }
}

fn get_output_file(
    url: &Url,
    output_dir: Option<&PathBuf>,
    all_paths: &mut Vec<PathBuf>,
) -> Option<BufWriter<File>> {
    if let Some(dir) = output_dir {
        let url_path = if url.path() == "/" {
            // If no path is given... call it "root"?
            "root"
        } else {
            // Omit leading slash
            &url.path()[1..]
        };
        let Some(out_path) = contained_path(dir, url_path) else {
            error!("path {url_path} escapes {}", dir.display());
            return None;
        };

        if all_paths.contains(&out_path) {
            error!("duplicate path {}", out_path.display());
            return None;
        }

        info!("Saving {url} to {}", out_path.display());

        if let Some(parent) = out_path.parent() {
            create_dir_all(parent).ok()?;
        }

        let f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&out_path)
            .ok()?;

        all_paths.push(out_path);
        Some(BufWriter::with_capacity(BUFWRITER_BUFFER_SIZE, f))
    } else {
        None
    }
}

enum Ready {
    Socket,
    Timeout,
}

// Wait for the socket to be readable or the timeout to fire.
async fn ready(
    socket: &crate::udp::Socket,
    mut timeout: Option<&mut Pin<Box<Sleep>>>,
) -> Result<Ready, io::Error> {
    let readable = pin!(socket.readable());
    let socket_ready = readable.map_ok(|()| Ready::Socket);
    let timeout_ready = timeout
        .as_mut()
        .map_or_else(|| Either::Right(futures::future::pending()), Either::Left)
        .map(|()| Ok(Ready::Timeout));
    select(socket_ready, timeout_ready).await.factor_first().0
}

/// Handles a given task on the provided [`Client`].
trait Handler {
    type Client: Client;

    fn handle(&mut self, client: &mut Self::Client) -> Res<bool>;
    fn take_tokens(&mut self) -> Vec<ResumptionToken>;
}

enum CloseState {
    NotClosing,
    Closing,
    Closed,
}

/// Network client, e.g. [`neqo_transport::Connection`] or [`neqo_http3::Http3Client`].
trait Client: Provider {
    const NO_ERROR: AppError;

    fn process_multiple_output(&mut self, now: Instant, max_datagrams: NonZeroUsize)
    -> OutputBatch;
    fn process_multiple_input<'a>(
        &mut self,
        dgrams: impl IntoIterator<Item = Datagram<&'a mut [u8]>>,
        now: Instant,
    );
    fn close<S>(&mut self, now: Instant, app_error: AppError, msg: S)
    where
        S: AsRef<str> + Display;
    fn is_closed(&self) -> Result<CloseState, CloseReason>;
    fn stats(&self) -> neqo_transport::Stats;
    fn take_resumption_token(&mut self, now: Instant) -> Option<ResumptionToken>;
    fn enable_resumption(&mut self, now: Instant, token: ResumptionToken) -> Res<()>;
    fn resumption_token(event: Self::Event) -> Option<ResumptionToken>;
}

struct Runner<'a, H: Handler> {
    socket: &'a mut crate::udp::Socket,
    client: H::Client,
    handler: H,
    timeout: Option<Pin<Box<Sleep>>>,
    args: &'a Args,
    recv_buf: RecvBuf,
}

#[allow(
    clippy::allow_attributes,
    clippy::future_not_send,
    reason = "This is example code; not all clippy versions flag it."
)]
impl<'a, H: Handler> Runner<'a, H> {
    fn new(
        socket: &'a mut crate::udp::Socket,
        client: H::Client,
        handler: H,
        args: &'a Args,
    ) -> Self {
        Self {
            socket,
            client,
            handler,
            args,
            timeout: None,
            recv_buf: RecvBuf::default(),
        }
    }

    async fn run(mut self) -> (Res<()>, Vec<ResumptionToken>) {
        let res = self.transfer().await;
        if self.args.shared.stats_enabled() {
            report_stats(&self.client.stats(), self.args.shared.stats_file.as_deref());
        }
        let mut tokens = self.handler.take_tokens();
        if self.args.needs_resumption_tokens() {
            tokens.extend(self.client.events().filter_map(H::Client::resumption_token)); // Not yet seen by the handler.
            // Fallback in case the connection closes before NEW_TOKEN arrives.
            tokens.extend(iter::from_fn(|| self.client.take_resumption_token(now())));
        }
        (res, tokens)
    }

    async fn transfer(&mut self) -> Res<()> {
        loop {
            let handler_done = self.handler.handle(&mut self.client)?;
            self.process_output().await?;
            if self.client.has_events() {
                continue;
            }

            match (handler_done, self.client.is_closed()?) {
                // more work; or no more work, already closing connection
                (true, CloseState::Closing) | (false, _) => {}
                // no more work, close and stop
                (true, CloseState::NotClosing) => {
                    self.client.close(now(), H::Client::NO_ERROR, "kthxbye!");
                    // Skip the closing period (RFC 9000 Section 10.2) after flushing.
                    self.process_output().await?;
                    break;
                }
                // no more work, connection closed, terminating
                (true, CloseState::Closed) => break,
            }

            match ready(self.socket, self.timeout.as_mut()).await? {
                Ready::Socket => self.process_multiple_input().await?,
                Ready::Timeout => {
                    self.timeout = None;
                }
            }
        }

        Ok(())
    }

    async fn process_output(&mut self) -> Result<(), io::Error> {
        loop {
            let max_datagrams = self
                .socket
                .max_gso_segments()
                .try_into()
                .inspect_err(|_| error!("Socket return GSO size of 0"))
                .map_err(|_| io::Error::from(ErrorKind::Unsupported))?;

            match self.client.process_multiple_output(now(), max_datagrams) {
                OutputBatch::DatagramBatch(dgram) => loop {
                    // Optimistically attempt sending datagram. In case the OS
                    // buffer is full, wait till socket is writable then try
                    // again.
                    match self.socket.send(&dgram) {
                        Ok(()) => break,
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            self.socket.writable().await?;
                            // Now try again.
                        }
                        Err(e)
                            if e.raw_os_error() == Some(libc::EIO) && dgram.num_datagrams() > 1 =>
                        {
                            info!(
                                "`libc::sendmsg` failed with {e}; quinn-udp will halt segmentation offload"
                            );
                            // Drop the packets and let QUIC handle retransmission.
                            break;
                        }
                        e @ Err(_) => return e,
                    }
                },
                OutputBatch::Callback(new_timeout) => {
                    debug!("Setting timeout of {new_timeout:?}");
                    self.timeout = Some(Box::pin(tokio::time::sleep(new_timeout)));
                    break;
                }
                OutputBatch::None => {
                    debug!("Output::None");
                    break;
                }
            }
        }

        Ok(())
    }

    async fn process_multiple_input(&mut self) -> Res<()> {
        while let Some(dgrams) = self.socket.recv(&mut self.recv_buf)? {
            self.client.process_multiple_input(dgrams, now());
            self.process_output().await?;
        }

        Ok(())
    }
}

fn qlog_new(args: &Args, hostname: &str, cid: &ConnectionId) -> Res<Qlog> {
    let Some(qlog_dir) = args.shared.qlog_dir.clone() else {
        return Ok(Qlog::disabled());
    };

    // hostname might be an IPv6 address, e.g. `[::1]`. `:` is an invalid
    // Windows file name character.
    #[cfg(windows)]
    let hostname: String = hostname
        .chars()
        .map(|c| if c == ':' { '_' } else { c })
        .collect();

    Qlog::enabled_with_file(
        qlog_dir,
        Role::Client,
        Some("Neqo client qlog".to_string()),
        Some("Neqo client qlog".to_string()),
        format!("client-{hostname}-{cid}"),
        now(),
    )
    .map_err(Error::Qlog)
}

const fn local_addr_for(remote_addr: &SocketAddr, local_port: u16) -> SocketAddr {
    match remote_addr {
        SocketAddr::V4(..) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), local_port),
        SocketAddr::V6(..) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), local_port),
    }
}

fn urls_by_origin(urls: &[Url]) -> impl Iterator<Item = ((String, u16), VecDeque<Url>)> + use<> {
    urls.iter()
        .fold(
            HashMap::<(String, u16), VecDeque<Url>>::default(),
            |mut map, url| {
                let authority = url.authority().expect("URL must have an authority (host)");
                let host = authority.host().to_string();
                let port = authority.port_u16().unwrap_or(443);
                map.entry((host, port)).or_default().push_back(url.clone());
                map
            },
        )
        .into_iter()
}

/// Creates a client with `new` and enables resumption with `token`, or without it if that fails.
fn with_resumption<C: Client>(token: Option<ResumptionToken>, new: impl Fn() -> Res<C>) -> Res<C> {
    let mut client = new()?;
    if let Some(token) = token
        && let Err(e) = client
            .enable_resumption(now(), token)
            .and_then(|()| client.is_closed().map(drop).map_err(Error::from))
    {
        warn!("Resumption token not usable, connecting without it: {e}");
        client = new()?;
    }
    Ok(client)
}

#[expect(
    clippy::future_not_send,
    clippy::missing_errors_doc,
    reason = "This is example code."
)]
pub async fn client(mut args: Args) -> Res<()> {
    neqo_common::log::init(args.shared.level_filter());
    init()?;

    args.update_for_tests();

    init()?;

    let origins: Vec<_> = urls_by_origin(&args.urls).collect();
    if args.resume
        && let Some(((host, _), _)) = origins.iter().find(|(_, urls)| urls.len() < 2)
    {
        error!("Resumption to {host} cannot work without at least 2 URLs");
        exit(127);
    }

    let mut store = args
        .token_store
        .as_deref()
        .map(TokenStore::load)
        .transpose()?
        .unwrap_or_default();

    let res: Res<()> = async {
        for ((host, port), mut urls) in origins {
            let origin = format!("{host}:{port}");
            let key = TokenStore::key(&args.shared.alpn, &origin);
            let remote_addr = origin.to_socket_addrs()?.find(|addr| {
                !matches!(
                    (addr, args.ipv4_only, args.ipv6_only),
                    (SocketAddr::V4(..), false, true) | (SocketAddr::V6(..), true, false)
                )
            });
            let Some(remote_addr) = remote_addr else {
                error!("No compatible address found for: {host}");
                save_tokens(&args, &store);
                exit(1);
            };
            let mut socket = crate::udp::Socket::bind(local_addr_for(&remote_addr, 0))?;
            if socket.may_fragment() {
                info!("Datagrams may be fragmented by the IP layer. Disabling PMTUD.");
                args.shared.quic_parameters.no_pmtud = true;
            }
            let real_local = socket.local_addr();
            info!(
                "{} Client connecting: {real_local:?} -> {remote_addr:?}",
                args.shared.alpn
            );

            let mut first = true;
            while !urls.is_empty() {
                let to_request = if (args.resume && first) || args.download_in_series {
                    urls.pop_front().into_iter().collect()
                } else {
                    mem::take(&mut urls)
                };

                first = false;

                let token = store.take(&key);
                let unused = token.clone();
                let restore = |_: &Error| store.extend(&key, unused);
                let (res, tokens) = if args.shared.alpn == "h3" {
                    let client = http3::create_client(&args, real_local, remote_addr, &host, token)
                        .inspect_err(restore)?;

                    let handler = http3::Handler::new(to_request, args.clone());

                    Box::pin(Runner::new(&mut socket, client, handler, &args).run()).await
                } else {
                    let client =
                        http09::create_client(&args, real_local, remote_addr, &host, token)
                            .inspect_err(restore)?;

                    let handler = http09::Handler::new(to_request, &args);

                    Box::pin(Runner::new(&mut socket, client, handler, &args).run()).await
                };
                store.extend(&key, tokens);
                res?;
            }
        }
        Ok(())
    }
    .await;

    save_tokens(&args, &store);
    res
}

fn save_tokens(args: &Args, store: &TokenStore) {
    if let Some(path) = &args.token_store {
        if let Err(e) = store.save(path) {
            error!("Failed to save resumption tokens: {e}");
        } else {
            info!("Resumption tokens saved to {}", path.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        mem,
        net::{IpAddr, Ipv6Addr, SocketAddr},
        path::PathBuf,
        time::Duration,
    };

    use neqo_common::Encoder;
    use neqo_http3::Http3State;
    use neqo_transport::{Connection, State, Version};
    use nss::ResumptionToken;
    use test_fixture::DEFAULT_SERVER_NAME;

    use super::{
        Args, Error, Handler, Res, Runner, TokenStore, client, http3, http09,
        token_store::tests::valid, urls_by_origin,
    };
    use crate::{now, temp_dir::TempDir, udp::Socket};

    const ADDR: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443);

    /// Returns a client holding a session ticket that no `NEW_TOKEN` has released yet.
    fn client_with_ticket() -> Connection {
        let (mut client, mut server) = test_fixture::connect();
        server.send_ticket(test_fixture::now(), &[]).unwrap();
        let out = server.process_output(test_fixture::now());
        client.process_input(out.dgram().unwrap(), test_fixture::now());
        client
    }

    #[test]
    fn hq_ciphers_set_with_resumption() {
        let mut args = Args::new(None, 1, 0, 1);
        args.shared.ciphers = vec!["TLS_CHACHA20_POLY1305_SHA256".into()];
        let token = client_with_ticket().take_resumption_token(test_fixture::now());
        let client = http09::create_client(&args, ADDR, ADDR, DEFAULT_SERVER_NAME, token).unwrap();
        assert_eq!(*client.state(), State::WaitInitial);
    }

    #[tokio::test]
    async fn failed_client_creation_keeps_token() {
        test_fixture::fixture_init();
        let dir = TempDir::new();
        let path = dir.path().join("tokens.json");
        let mut args = Args::new(None, 1, 0, 1);
        let ((host, port), _) = urls_by_origin(&args.urls).next().unwrap();
        let key = TokenStore::key("h3", &format!("{host}:{port}"));
        let mut store = TokenStore::default();
        store.extend(&key, [valid(b"t")]);
        store.save(&path).unwrap();
        args.set_token_store(path.clone());
        args.set_qlog_dir(path.clone()); // Not a directory, so creating the client fails.
        assert!(client(args).await.is_err());
        let token = TokenStore::load(&path).unwrap().take(&key).unwrap();
        assert_eq!(token.as_ref(), b"t");
    }

    struct FailingHandler(Vec<ResumptionToken>);

    impl Handler for FailingHandler {
        type Client = Connection;

        fn handle(&mut self, _client: &mut Connection) -> Res<bool> {
            Err(Error::Application(42))
        }

        fn take_tokens(&mut self) -> Vec<ResumptionToken> {
            mem::take(&mut self.0)
        }
    }

    #[tokio::test]
    async fn failed_transfer_returns_tokens() {
        test_fixture::fixture_init();
        let mut args = Args::new(None, 1, 0, 1);
        args.set_token_store(PathBuf::from("tokens.json"));
        let mut socket = Socket::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).unwrap();
        let token = ResumptionToken::new(b"t".to_vec(), now());
        let handler = FailingHandler(vec![token.clone()]);
        let runner = Runner::new(&mut socket, client_with_ticket(), handler, &args);
        let (res, tokens) = runner.run().await;
        assert!(matches!(res, Err(Error::Application(42))));
        assert_eq!(tokens.len(), 2); // The handler's token and the client's ticket.
        assert_eq!(tokens[0], token);
    }

    #[tokio::test]
    async fn failed_transfer_returns_queued_token() {
        test_fixture::fixture_init();
        let mut args = Args::new(None, 1, 0, 1);
        args.set_token_store(PathBuf::from("tokens.json"));
        let mut socket = Socket::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).unwrap();
        let mut client = client_with_ticket();
        _ = client.process_output(test_fixture::now() + Duration::from_secs(10)); // Releases the ticket as an event.
        let runner = Runner::new(&mut socket, client, FailingHandler(Vec::new()), &args);
        let (res, tokens) = runner.run().await;
        assert!(matches!(res, Err(Error::Application(42))));
        assert_eq!(tokens.len(), 1);
    }

    fn export_enabled(token_store: Option<PathBuf>) -> bool {
        let mut args = Args::new(None, 1, 0, 1);
        args.token_store = token_store;
        args.connection_parameters("h3")
            .plaintext_resumption_export_enabled()
    }

    #[test]
    fn connection_parameters_plaintext_export() {
        assert!(export_enabled(Some(PathBuf::from("tokens.json"))));
        assert!(!export_enabled(None));
    }

    #[test]
    fn unusable_token_not_fatal() {
        test_fixture::fixture_init();
        let args = Args::new(None, 1, 0, 1);
        let mut transport_token = Encoder::default();
        transport_token
            .encode_uint(4, Version::Version1.wire_version())
            .encode_varint(0u64)
            .encode_vvec(&[])
            .encode_vvec(&[])
            .encode(b"not a TLS token");
        let mut h3_token = Encoder::default();
        h3_token.encode_vvec(&[]).encode(transport_token.as_ref());
        let token = |enc: &Encoder| Some(ResumptionToken::new(enc.as_ref().to_vec(), now()));

        let client = http3::create_client(&args, ADDR, ADDR, "a", token(&h3_token)).unwrap();
        assert_eq!(client.state(), Http3State::Initializing);
        let client =
            http09::create_client(&args, ADDR, ADDR, "a", token(&transport_token)).unwrap();
        assert_eq!(*client.state(), State::Init);
    }
}
