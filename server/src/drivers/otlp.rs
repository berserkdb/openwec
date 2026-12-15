//! The `Otlp` output driver: sends events as OTLP/HTTP export requests for
//! logs, JSON encoded, built from records of the `Otlp` format. The events of
//! all clients of a subscription are gathered into as few requests as the
//! batching limits allow, each client under its own resource.
//!
//! A write counts as done only when the receiver answers 2xx to the request
//! its events went in. Any other answer, or no answer in time, fails every
//! write in that request: OpenWEC then does not store those clients'
//! bookmarks, and they send the events again.

use std::{fs, io::Write, str::FromStr, sync::Arc, time::Duration};

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use common::subscription::OtlpConfiguration;
use flate2::{write::GzEncoder, Compression};
use log::{debug, warn};
use metrics::counter;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_ENCODING, CONTENT_TYPE};
use serde::Serialize;
use tokio::{
    sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::{sleep_until, Instant},
};

use crate::{
    event::EventMetadata,
    formats::otlp::{record_computer, KeyValue},
    monitoring::{OUTPUT_OTLP_REJECTED_RECORDS, SUBSCRIPTION_NAME, SUBSCRIPTION_UUID},
    output::OutputDriver,
};

const SCOPE_NAME: &str = "openwec";

const RESOURCE_HOST_NAME: &str = "host.name";
const RESOURCE_CLIENT_ADDRESS: &str = "client.address";
const RESOURCE_CLIENT: &str = "openwec.client";
const RESOURCE_NODE: &str = "openwec.node";
const RESOURCE_SUBSCRIPTION_UUID: &str = "openwec.subscription.uuid";
const RESOURCE_SUBSCRIPTION_NAME: &str = "openwec.subscription.name";
const RESOURCE_SUBSCRIPTION_VERSION: &str = "openwec.subscription.version";
const RESOURCE_SUBSCRIPTION_URI: &str = "openwec.subscription.uri";

#[derive(Serialize)]
struct Resource<'a> {
    attributes: Vec<KeyValue<'a>>,
}

#[derive(Serialize)]
struct Scope {
    name: &'static str,
    version: &'static str,
}

/// The `resourceLogs` elements of a client's write, comma separated: one per
/// `Computer` its events name, in the order each first appears, so that
/// `host.name` describes every record under it. A client forwarding for other
/// computers, such as another collector, thus yields several.
fn client_resource_logs(metadata: &EventMetadata, records: &[Arc<String>]) -> Result<String> {
    let mut groups: Vec<(Option<String>, Vec<Arc<String>>)> = Vec::new();
    for record in records {
        let computer = record_computer(record);
        match groups.iter_mut().find(|(name, _)| *name == computer) {
            Some((_, group)) => group.push(record.clone()),
            None => groups.push((computer, vec![record.clone()])),
        }
    }
    let mut elements = Vec::with_capacity(groups.len());
    for (computer, group) in &groups {
        elements.push(resource_logs(metadata, computer.as_deref(), group)?);
    }
    Ok(elements.join(","))
}

/// One `resourceLogs` element: events of one computer under their resource.
fn resource_logs(
    metadata: &EventMetadata,
    computer: Option<&str>,
    records: &[Arc<String>],
) -> Result<String> {
    let client_address = metadata.addr().ip().to_string();
    let mut attributes = vec![
        KeyValue::string(RESOURCE_CLIENT_ADDRESS, &client_address),
        KeyValue::string(RESOURCE_CLIENT, metadata.client()),
        KeyValue::string(RESOURCE_SUBSCRIPTION_UUID, metadata.subscription_uuid()),
        KeyValue::string(RESOURCE_SUBSCRIPTION_NAME, metadata.subscription_name()),
        KeyValue::string(
            RESOURCE_SUBSCRIPTION_VERSION,
            metadata.subscription_version(),
        ),
    ];
    if let Some(node) = metadata.node_name() {
        attributes.push(KeyValue::string(RESOURCE_NODE, node));
    }
    if let Some(uri) = metadata.subscription_uri() {
        attributes.push(KeyValue::string(RESOURCE_SUBSCRIPTION_URI, uri));
    }
    if let Some(computer) = computer {
        attributes.push(KeyValue::string(RESOURCE_HOST_NAME, computer));
    }
    let resource = serde_json::to_string(&Resource { attributes })?;
    let scope = serde_json::to_string(&Scope {
        name: SCOPE_NAME,
        version: env!("CARGO_PKG_VERSION"),
    })?;

    let records_len: usize = records.iter().map(|r| r.len() + 1).sum();
    let mut element = String::with_capacity(records_len + resource.len() + scope.len() + 64);
    element.push_str(r#"{"resource":"#);
    element.push_str(&resource);
    element.push_str(r#","scopeLogs":[{"scope":"#);
    element.push_str(&scope);
    element.push_str(r#","logRecords":["#);
    for (index, record) in records.iter().enumerate() {
        if index > 0 {
            element.push(',');
        }
        element.push_str(record);
    }
    element.push_str("]}]}");
    Ok(element)
}

/// Bytes an export request adds around its `resourceLogs` elements.
const REQUEST_OVERHEAD_BYTES: usize = r#"{"resourceLogs":[]}"#.len();

fn export_request(batch: &[Pending]) -> String {
    let len = REQUEST_OVERHEAD_BYTES + batch.iter().map(|p| p.element.len() + 1).sum::<usize>();
    let mut request = String::with_capacity(len);
    request.push_str(r#"{"resourceLogs":["#);
    for (index, pending) in batch.iter().enumerate() {
        if index > 0 {
            request.push(',');
        }
        request.push_str(&pending.element);
    }
    request.push_str("]}");
    request
}

/// The number of records a 2xx response says were rejected, if it says so.
/// OTLP/JSON may encode this 64-bit count as a string or as a number.
fn rejected_records(response_body: &[u8]) -> Option<(u64, String)> {
    let value: serde_json::Value = serde_json::from_slice(response_body).ok()?;
    let partial = value.get("partialSuccess")?;
    let rejected = match partial.get("rejectedLogRecords")? {
        serde_json::Value::String(s) => s.parse().ok()?,
        serde_json::Value::Number(n) => n.as_u64()?,
        _ => return None,
    };
    let message = partial
        .get("errorMessage")
        .and_then(|m| m.as_str())
        .unwrap_or_default()
        .to_owned();
    Some((rejected, message))
}

/// One client's write, waiting in a batch for the answer to its request.
struct Pending {
    element: String,
    records: usize,
    metadata: Arc<EventMetadata>,
    done: oneshot::Sender<std::result::Result<(), Arc<String>>>,
}

/// Sends batches: shared by the batcher and the requests it starts.
struct Sender {
    config: OtlpConfiguration,
    client: reqwest::Client,
    url: reqwest::Url,
    headers: HeaderMap,
}

impl Sender {
    async fn send(&self, batch: &[Pending]) -> Result<()> {
        let request = export_request(batch);
        let records: usize = batch.iter().map(|p| p.records).sum();
        debug!(
            "Sending {} records of {} clients ({} bytes) to {}",
            records,
            batch.len(),
            request.len(),
            self.url
        );

        let mut builder = self
            .client
            .post(self.url.clone())
            .headers(self.headers.clone())
            .header(CONTENT_TYPE, "application/json");
        builder = if self.config.gzip() {
            let compressed = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
                encoder.write_all(request.as_bytes())?;
                Ok(encoder.finish()?)
            })
            .await??;
            builder.header(CONTENT_ENCODING, "gzip").body(compressed)
        } else {
            builder.body(request)
        };

        let response = builder
            .send()
            .await
            .with_context(|| format!("Failed to send OTLP request to {}", self.url))?;
        let status = response.status();
        let body = response.bytes().await.unwrap_or_default();
        if !status.is_success() {
            bail!(
                "OTLP receiver {} answered {}: {}",
                self.url,
                status,
                String::from_utf8_lossy(&body[..body.len().min(512)])
            );
        }

        // Rejected records are not sent again: the receiver refused them, and
        // failing the batch would make the clients resend them forever.
        if let Some((rejected, message)) = rejected_records(&body) {
            if rejected > 0 {
                warn!(
                    "OTLP receiver {} rejected {} of {} records: {}",
                    self.url, rejected, records, message
                );
                if let Some(first) = batch.first() {
                    counter!(OUTPUT_OTLP_REJECTED_RECORDS,
                        SUBSCRIPTION_NAME => first.metadata.subscription_name().to_owned(),
                        SUBSCRIPTION_UUID => first.metadata.subscription_uuid().to_owned())
                    .increment(rejected);
                }
            }
        }
        Ok(())
    }
}

/// Answers every write of the batch with the outcome of its one request.
async fn send_batch(sender: Arc<Sender>, batch: Vec<Pending>, _permit: OwnedSemaphorePermit) {
    let outcome = sender
        .send(&batch)
        .await
        .map_err(|e| Arc::new(format!("{:#}", e)));
    for pending in batch {
        // The writer may have gone away; nothing then waits for the answer.
        let _ = pending.done.send(outcome.clone());
    }
}

/// Gathers writes into batches. A batch is sent when it reaches `max_batch_bytes`
/// or `max_batch_delay_ms` after its first write; a write that would push it past
/// `max_batch_bytes` starts the next one. Ends once every `OutputOtlp` handle is
/// gone and the writes already queued are answered.
async fn run_batcher(sender: Arc<Sender>, mut queue: mpsc::Receiver<Pending>) {
    let batching = sender.config.batching().clone();
    let max_bytes = usize::try_from(batching.max_bytes()).unwrap_or(usize::MAX);
    let max_delay = Duration::from_millis(batching.max_delay_ms());
    let permits = Arc::new(Semaphore::new(
        usize::try_from(batching.max_concurrent_requests()).unwrap_or(usize::MAX),
    ));
    let mut requests = JoinSet::new();
    let mut carried: Option<Pending> = None;
    let mut open = true;

    while open || carried.is_some() {
        let first = match carried.take() {
            Some(pending) => pending,
            None => match queue.recv().await {
                Some(pending) => pending,
                None => break,
            },
        };
        let deadline = Instant::now() + max_delay;
        let mut bytes = REQUEST_OVERHEAD_BYTES + first.element.len();
        let mut batch = vec![first];
        while open && bytes < max_bytes {
            tokio::select! {
                next = queue.recv() => match next {
                    Some(pending) if bytes + pending.element.len() + 1 > max_bytes => {
                        carried = Some(pending);
                        break;
                    }
                    Some(pending) => {
                        bytes += pending.element.len() + 1;
                        batch.push(pending);
                    }
                    None => open = false,
                },
                _ = sleep_until(deadline) => break,
            }
        }

        // Waits while `max_concurrent_requests` are in flight: writes then queue up
        // and the next batches fill.
        match permits.clone().acquire_owned().await {
            Ok(permit) => {
                requests.spawn(send_batch(sender.clone(), batch, permit));
            }
            Err(_) => {
                let failure = Arc::new("OTLP output is shutting down".to_owned());
                for pending in batch {
                    let _ = pending.done.send(Err(failure.clone()));
                }
            }
        }
        while requests.try_join_next().is_some() {}
    }
    while requests.join_next().await.is_some() {}
}

/// Writes wait for the answer to the request their batch went in, so a client
/// is acknowledged only once the receiver has accepted its events.
pub struct OutputOtlp {
    queue: mpsc::Sender<Pending>,
}

impl OutputOtlp {
    pub fn new(config: &OtlpConfiguration) -> Result<Self> {
        let url = reqwest::Url::parse(config.url())
            .with_context(|| format!("Invalid OTLP url {}", config.url()))?;

        let mut headers = HeaderMap::new();
        for (name, value) in config.headers() {
            let header_name = HeaderName::from_str(name)
                .with_context(|| format!("Invalid OTLP header name {}", name))?;
            if header_name == CONTENT_TYPE || header_name == CONTENT_ENCODING {
                bail!("OTLP header {} is set by the driver", name);
            }
            let mut header_value = HeaderValue::from_str(value)
                .with_context(|| format!("Invalid value for OTLP header {}", name))?;
            header_value.set_sensitive(true);
            headers.insert(header_name, header_value);
        }

        // One client per output: its pool keeps a connection for each request
        // that may be in flight, reused from batch to batch.
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.timeout_secs()))
            .pool_max_idle_per_host(
                usize::try_from(config.batching().max_concurrent_requests()).unwrap_or(usize::MAX),
            );
        for path in config.tls_certificate_authorities() {
            let pem = fs::read(path)
                .with_context(|| format!("Could not read certificate authority {}", path))?;
            for certificate in reqwest::Certificate::from_pem_bundle(&pem)
                .with_context(|| format!("Invalid certificate authority file {}", path))?
            {
                builder = builder.add_root_certificate(certificate);
            }
        }
        let client = builder
            .build()
            .context("Could not build the OTLP HTTP client")?;
        let runtime = tokio::runtime::Handle::try_current()
            .context("The OTLP output needs a Tokio runtime")?;

        debug!("Initialize OTLP output with config {:?}", config);
        let sender = Arc::new(Sender {
            config: config.clone(),
            client,
            url,
            headers,
        });
        let (queue, receiver) = mpsc::channel(QUEUE_CAPACITY);
        runtime.spawn(run_batcher(sender, receiver));
        Ok(Self { queue })
    }
}

/// Writes waiting to join a batch; more wait for room.
const QUEUE_CAPACITY: usize = 1024;

#[async_trait]
impl OutputDriver for OutputOtlp {
    async fn write(
        &self,
        metadata: Arc<EventMetadata>,
        events: Arc<Vec<Arc<String>>>,
    ) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let (done, answer) = oneshot::channel();
        let pending = Pending {
            element: client_resource_logs(&metadata, &events)?,
            records: events.len(),
            metadata,
            done,
        };
        if self.queue.send(pending).await.is_err() {
            bail!("OTLP output is shut down");
        }
        match answer.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(message)) => Err(anyhow!("{}", message)),
            Err(_) => bail!("OTLP batch was dropped before it was sent"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap, convert::Infallible, io::Read, net::SocketAddr, str::FromStr,
        sync::Arc, time::Duration,
    };

    use chrono::Utc;
    use common::{
        settings,
        subscription::{OtlpBatching, OtlpConfiguration, SubscriptionData, SubscriptionUuid},
    };
    use flate2::read::GzDecoder;
    use http_body_util::{BodyExt, Full};
    use hyper::{body::Bytes, service::service_fn, Request, Response, StatusCode};
    use hyper_util::rt::TokioIo;
    use serde_json::{json, Value};
    use tokio::{net::TcpListener, sync::mpsc};
    use uuid::Uuid;

    use super::{client_resource_logs, OutputOtlp, REQUEST_OVERHEAD_BYTES};
    use crate::{
        event::{EventData, EventMetadata},
        formats::otlp::OtlpFormat,
        output::{OutputDriver, OutputDriversContext, OutputFormat},
        subscription::Subscription,
    };

    const EVENT: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4624</EventID><Level>0</Level><TimeCreated SystemTime='2022-12-14T16:06:51Z'/><EventRecordID>7</EventRecordID><Channel>Security</Channel><Computer>win10.windomain.local</Computer></System></Event>"#;

    struct Received {
        // Numbers the receiver's connections in the order it accepted them
        connection: usize,
        path: String,
        headers: hyper::HeaderMap,
        body: Vec<u8>,
    }

    /// A receiver on a free local port that answers every request with
    /// `status` and `body` after `delay`, and reports what it received.
    async fn receiver(
        status: StatusCode,
        body: &'static str,
        delay: Duration,
    ) -> (SocketAddr, mpsc::UnboundedReceiver<Received>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut accepted = 0;
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let connection = accepted;
                accepted += 1;
                let tx = tx.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request: Request<hyper::body::Incoming>| {
                        let tx = tx.clone();
                        async move {
                            let path = request.uri().path().to_owned();
                            let headers = request.headers().clone();
                            let received = request.into_body().collect().await.unwrap().to_bytes();
                            tx.send(Received {
                                connection,
                                path,
                                headers,
                                body: received.to_vec(),
                            })
                            .unwrap();
                            tokio::time::sleep(delay).await;
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(status)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from_static(body.as_bytes())))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        (addr, rx)
    }

    fn metadata() -> EventMetadata {
        metadata_from("192.168.58.100:5985", "WIN10$@WINDOMAIN.LOCAL")
    }

    fn metadata_from(addr: &str, client: &str) -> EventMetadata {
        let mut output_context = OutputDriversContext::new(&settings::Outputs::default());
        let mut subscription_data = SubscriptionData::new("Test", "");
        subscription_data.set_uuid(SubscriptionUuid(
            Uuid::from_str("8B18D83D-2964-4F35-AC3B-6F4E6FFA727B").unwrap(),
        ));
        let subscription = Subscription::from_data(subscription_data, &mut output_context).unwrap();
        let mut metadata = EventMetadata::new(
            &SocketAddr::from_str(addr).unwrap(),
            client,
            Some("openwec-1".to_owned()),
            &subscription,
            "188BB736-9441-5C66-188B-B73694415C66".to_string(),
            None,
        );
        metadata.set_time_received(
            chrono::DateTime::parse_from_rfc3339("2022-12-14T17:07:03.331+01:00")
                .unwrap()
                .with_timezone(&Utc),
        );
        metadata
    }

    fn output(addr: SocketAddr, gzip: bool, timeout_secs: u64) -> OutputOtlp {
        batched_output(
            addr,
            gzip,
            timeout_secs,
            OtlpBatching::new(1 << 20, 0, 4).unwrap(),
        )
    }

    fn batched_output(
        addr: SocketAddr,
        gzip: bool,
        timeout_secs: u64,
        batching: OtlpBatching,
    ) -> OutputOtlp {
        let config = OtlpConfiguration::new(
            format!("http://{}/v1/logs", addr),
            HashMap::from([("Authorization".to_owned(), "Bearer secret".to_owned())]),
            timeout_secs,
            gzip,
            Vec::new(),
            batching,
        )
        .unwrap();
        OutputOtlp::new(&config).unwrap()
    }

    async fn write(output: &OutputOtlp, count: usize) -> anyhow::Result<()> {
        write_from(output, metadata(), count).await
    }

    async fn write_from(
        output: &OutputOtlp,
        metadata: EventMetadata,
        count: usize,
    ) -> anyhow::Result<()> {
        let record = OtlpFormat
            .format(&metadata, &EventData::new(Arc::new(EVENT.to_owned()), true))
            .unwrap();
        output
            .write(Arc::new(metadata), Arc::new(vec![record; count]))
            .await
    }

    fn clients(count: usize) -> Vec<EventMetadata> {
        (0..count)
            .map(|i| {
                metadata_from(
                    &format!("192.168.58.{}:5985", 100 + i),
                    &format!("WIN{}$@WINDOMAIN.LOCAL", i),
                )
            })
            .collect()
    }

    /// The client addresses and record counts of each `resourceLogs` in a request.
    fn resources(request: &Received) -> Vec<(String, usize)> {
        let mut body = Vec::new();
        GzDecoder::new(&request.body[..])
            .read_to_end(&mut body)
            .unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        body["resourceLogs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|resource_logs| {
                let address = resource_logs["resource"]["attributes"][0]["value"]["stringValue"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                let records = resource_logs["scopeLogs"][0]["logRecords"]
                    .as_array()
                    .unwrap()
                    .len();
                (address, records)
            })
            .collect()
    }

    #[tokio::test]
    async fn test_otlp_batches_clients_into_one_request() {
        let (addr, mut received) = receiver(StatusCode::OK, "{}", Duration::ZERO).await;
        let output = batched_output(addr, true, 5, OtlpBatching::new(1 << 20, 500, 4).unwrap());
        let writes = clients(3)
            .into_iter()
            .enumerate()
            .map(|(i, metadata)| write_from(&output, metadata, i + 1));
        for result in futures::future::join_all(writes).await {
            result.unwrap();
        }

        let request = received.recv().await.unwrap();
        let mut resources = resources(&request);
        resources.sort();
        assert_eq!(
            resources,
            vec![
                ("192.168.58.100".to_owned(), 1),
                ("192.168.58.101".to_owned(), 2),
                ("192.168.58.102".to_owned(), 3),
            ]
        );
        assert!(received.try_recv().is_err());
    }

    #[tokio::test]
    async fn test_otlp_one_resource_per_computer() {
        let (addr, mut received) = receiver(StatusCode::OK, "{}", Duration::ZERO).await;
        let metadata = metadata();
        let record = |computer: &str| {
            let raw = EVENT.replace("win10.windomain.local", computer);
            OtlpFormat
                .format(&metadata, &EventData::new(Arc::new(raw), true))
                .unwrap()
        };
        let records = vec![
            record("ws2.windomain.local"),
            record("ws1.windomain.local"),
            record("ws2.windomain.local"),
            OtlpFormat
                .format(
                    &metadata,
                    &EventData::new(Arc::new("<Event".to_owned()), true),
                )
                .unwrap(),
        ];
        output(addr, true, 5)
            .write(Arc::new(metadata.clone()), Arc::new(records))
            .await
            .unwrap();

        let request = received.recv().await.unwrap();
        let mut body = Vec::new();
        GzDecoder::new(&request.body[..])
            .read_to_end(&mut body)
            .unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        let hosts: Vec<(Option<String>, usize)> = body["resourceLogs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|resource_logs| {
                let host = resource_logs["resource"]["attributes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|attribute| attribute["key"] == "host.name")
                    .map(|attribute| {
                        attribute["value"]["stringValue"]
                            .as_str()
                            .unwrap()
                            .to_owned()
                    });
                let records = resource_logs["scopeLogs"][0]["logRecords"]
                    .as_array()
                    .unwrap()
                    .len();
                (host, records)
            })
            .collect();
        assert_eq!(
            hosts,
            vec![
                (Some("ws2.windomain.local".to_owned()), 2),
                (Some("ws1.windomain.local".to_owned()), 1),
                (None, 1),
            ]
        );
    }

    #[tokio::test]
    async fn test_otlp_reuses_connections() {
        let (addr, mut received) = receiver(StatusCode::OK, "{}", Duration::ZERO).await;
        let output = output(addr, true, 5);
        for _ in 0..5 {
            write(&output, 1).await.unwrap();
        }
        let mut connections = Vec::new();
        while let Ok(request) = received.try_recv() {
            connections.push(request.connection);
        }
        assert_eq!(connections, vec![0; 5]);
    }

    #[tokio::test]
    async fn test_otlp_batches_stop_at_max_bytes() {
        let (addr, mut received) = receiver(StatusCode::OK, "{}", Duration::ZERO).await;
        let record = OtlpFormat
            .format(
                &metadata(),
                &EventData::new(Arc::new(EVENT.to_owned()), true),
            )
            .unwrap();
        let write_bytes = client_resource_logs(&metadata(), &[record.clone(), record])
            .unwrap()
            .len();
        // Room for one write of two records, never for two writes.
        let max_bytes = u64::try_from(REQUEST_OVERHEAD_BYTES + write_bytes + 10).unwrap();
        let output = batched_output(addr, true, 5, OtlpBatching::new(max_bytes, 500, 4).unwrap());
        let writes = clients(3)
            .into_iter()
            .map(|metadata| write_from(&output, metadata, 2));
        for result in futures::future::join_all(writes).await {
            result.unwrap();
        }
        // A write larger than max_batch_bytes on its own is still sent, alone.
        write(&output, 5).await.unwrap();

        let mut sizes = Vec::new();
        while let Ok(request) = received.try_recv() {
            sizes.push(
                resources(&request)
                    .iter()
                    .map(|(_, n)| *n)
                    .collect::<Vec<_>>(),
            );
        }
        assert_eq!(sizes, vec![vec![2], vec![2], vec![2], vec![5]]);
    }

    #[tokio::test]
    async fn test_otlp_failed_request_fails_every_write_in_it() {
        let (addr, mut received) =
            receiver(StatusCode::SERVICE_UNAVAILABLE, "", Duration::ZERO).await;
        let output = batched_output(addr, true, 5, OtlpBatching::new(1 << 20, 500, 4).unwrap());
        let writes = clients(3)
            .into_iter()
            .map(|metadata| write_from(&output, metadata, 1));
        for result in futures::future::join_all(writes).await {
            assert!(result.unwrap_err().to_string().contains("503"));
        }
        assert_eq!(resources(&received.recv().await.unwrap()).len(), 3);
        assert!(received.try_recv().is_err());
    }

    #[tokio::test]
    async fn test_otlp_request() {
        for gzip in [true, false] {
            let (addr, mut received) = receiver(StatusCode::OK, "{}", Duration::ZERO).await;
            write(&output(addr, gzip, 5), 2).await.unwrap();

            let request = received.recv().await.unwrap();
            assert_eq!(request.path, "/v1/logs");
            assert_eq!(request.headers["content-type"], "application/json");
            assert_eq!(request.headers["authorization"], "Bearer secret");
            let body = if gzip {
                assert_eq!(request.headers["content-encoding"], "gzip");
                let mut body = Vec::new();
                GzDecoder::new(&request.body[..])
                    .read_to_end(&mut body)
                    .unwrap();
                body
            } else {
                assert!(request.headers.get("content-encoding").is_none());
                request.body
            };

            let body: Value = serde_json::from_slice(&body).unwrap();
            let resource_logs = &body["resourceLogs"][0];
            assert_eq!(
                resource_logs["resource"],
                json!({ "attributes": [
                    { "key": "client.address", "value": { "stringValue": "192.168.58.100" } },
                    { "key": "openwec.client", "value": { "stringValue": "WIN10$@WINDOMAIN.LOCAL" } },
                    { "key": "openwec.subscription.uuid", "value": { "stringValue": "8B18D83D-2964-4F35-AC3B-6F4E6FFA727B" } },
                    { "key": "openwec.subscription.name", "value": { "stringValue": "Test" } },
                    { "key": "openwec.subscription.version", "value": { "stringValue": "188BB736-9441-5C66-188B-B73694415C66" } },
                    { "key": "openwec.node", "value": { "stringValue": "openwec-1" } },
                    { "key": "host.name", "value": { "stringValue": "win10.windomain.local" } },
                ]})
            );
            let scope_logs = &resource_logs["scopeLogs"][0];
            assert_eq!(scope_logs["scope"]["name"], "openwec");
            let records = scope_logs["logRecords"].as_array().unwrap();
            assert_eq!(records.len(), 2);
            assert_eq!(records[0]["body"]["stringValue"], EVENT);
        }
    }

    #[tokio::test]
    async fn test_otlp_responses() {
        // (status, response body, whether the write succeeds)
        let cases = [
            (StatusCode::OK, "{}", true),
            (StatusCode::ACCEPTED, "", true),
            (
                StatusCode::OK,
                r#"{"partialSuccess":{"rejectedLogRecords":"1","errorMessage":"bad record"}}"#,
                true,
            ),
            (StatusCode::TOO_MANY_REQUESTS, "", false),
            (StatusCode::BAD_REQUEST, "bad request", false),
            (StatusCode::SERVICE_UNAVAILABLE, "", false),
        ];
        for (status, body, succeeds) in cases {
            let (addr, _received) = receiver(status, body, Duration::ZERO).await;
            let result = write(&output(addr, true, 5), 1).await;
            assert_eq!(result.is_ok(), succeeds, "status {}: {:?}", status, result);
        }
    }

    #[tokio::test]
    async fn test_otlp_timeout_fails_the_write() {
        let (addr, _received) = receiver(StatusCode::OK, "{}", Duration::from_secs(10)).await;
        assert!(write(&output(addr, true, 1), 1).await.is_err());
    }

    #[tokio::test]
    async fn test_otlp_silent_receiver_fails_the_write() {
        // Bound for the whole test, but never accepting: nothing answers.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(write(&output(addr, true, 1), 1).await.is_err());
        drop(listener);
    }

    #[test]
    fn test_otlp_configuration_errors() {
        let cases = [
            ("ftp://example.com/v1/logs", HashMap::new(), 30),
            ("http://example.com/v1/logs", HashMap::new(), 0),
            (
                "http://example.com/v1/logs",
                HashMap::from([(String::new(), "x".to_owned())]),
                30,
            ),
        ];
        for (url, headers, timeout_secs) in cases {
            assert!(
                OtlpConfiguration::new(
                    url.to_owned(),
                    headers,
                    timeout_secs,
                    true,
                    Vec::new(),
                    OtlpBatching::default()
                )
                .is_err(),
                "{}",
                url
            );
        }

        let reserved = OtlpConfiguration::new(
            "http://example.com/v1/logs".to_owned(),
            HashMap::from([("Content-Type".to_owned(), "text/plain".to_owned())]),
            30,
            true,
            Vec::new(),
            OtlpBatching::default(),
        )
        .unwrap();
        assert!(OutputOtlp::new(&reserved).is_err());
        assert!(OtlpBatching::new(0, 0, 1).is_err());
        assert!(OtlpBatching::new(1, 0, 0).is_err());
    }

    #[test]
    fn test_otlp_configuration_debug_hides_header_values() {
        let config = OtlpConfiguration::new(
            "http://example.com/v1/logs".to_owned(),
            HashMap::from([("Authorization".to_owned(), "Bearer secret".to_owned())]),
            30,
            true,
            Vec::new(),
            OtlpBatching::default(),
        )
        .unwrap();
        let debug = format!("{:?}", config);
        assert!(debug.contains("Authorization"));
        assert!(!debug.contains("secret"));
    }
}
