use async_trait::async_trait;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use std::collections::HashMap;
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: HashMap<String, String>,
    pub body: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("invalid http request: {0}")]
    InvalidRequest(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("request timed out")]
    Timeout,
}

#[async_trait]
pub trait HttpTransport: Send + Sync {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError>;
}

#[derive(Clone)]
pub struct HyperHttpTransport {
    timeout: Duration,
    client: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
}

impl HyperHttpTransport {
    pub fn new(timeout: Duration) -> Self {
        // Use ring (pure C/asm, zero CMake requirement) with explicit Mozilla webpki roots.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let https = HttpsConnectorBuilder::new()
            .with_provider_and_webpki_roots(provider)
            .expect("ring crypto provider must support TLS 1.2/1.3")
            .https_or_http()
            .enable_http1()
            .build();
        let client = Client::builder(TokioExecutor::new()).build(https);
        Self { timeout, client }
    }

    /// Validates that a URL uses an accepted scheme (`https` or `http`) and has a host.
    pub fn supports_uri(url: &str) -> Result<hyper::Uri, TransportError> {
        let uri: hyper::Uri = url.parse().map_err(|e: hyper::http::uri::InvalidUri| {
            TransportError::InvalidRequest(e.to_string())
        })?;
        match uri.scheme_str() {
            Some("https") | Some("http") if uri.host().is_some() => Ok(uri),
            _ => Err(TransportError::InvalidRequest(format!(
                "unsupported url '{url}': expected http:// or https:// with host"
            ))),
        }
    }
}

impl Default for HyperHttpTransport {
    fn default() -> Self {
        Self::new(Duration::from_secs(5))
    }
}

#[async_trait]
impl HttpTransport for HyperHttpTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let uri = Self::supports_uri(&request.url)?;
        let method = hyper::Method::from_bytes(request.method.as_bytes())
            .map_err(|e| TransportError::InvalidRequest(e.to_string()))?;
        let mut builder = hyper::Request::builder().method(method).uri(uri);
        for (k, v) in &request.headers {
            builder = builder.header(k.as_str(), v.as_str());
        }
        let body_bytes = request.body.unwrap_or_default();
        let req = builder
            .body(Full::new(Bytes::from(body_bytes)))
            .map_err(|e| TransportError::InvalidRequest(e.to_string()))?;

        let resp = tokio::time::timeout(self.timeout, self.client.request(req))
            .await
            .map_err(|_| TransportError::Timeout)?
            .map_err(|e| TransportError::Network(e.to_string()))?;

        let status = resp.status().as_u16();
        let mut headers = HashMap::new();
        for (k, v) in resp.headers() {
            if let Ok(vs) = v.to_str() {
                headers.insert(k.as_str().to_lowercase(), vs.to_string());
            }
        }
        let collected = tokio::time::timeout(self.timeout, resp.into_body().collect())
            .await
            .map_err(|_| TransportError::Timeout)?
            .map_err(|e| TransportError::Network(e.to_string()))?;

        Ok(HttpResponse {
            status,
            headers,
            body: collected.to_bytes().to_vec(),
        })
    }
}
