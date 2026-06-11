//! Library entrypoint for the DoIP MitM proxy CLI, shared by the standalone
//! `doip-mitm-cli` binary and the unified `meru` binary.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use clap::Args;
use meru_doip_mitm::{run_proxy, MitmConfig, MitmSink, PrintlnSink, WireFormatSink};
use tokio::net::TcpStream;
use tracing::info;

/// Arguments for the transparent DoIP MitM proxy.
#[derive(Debug, Args)]
pub struct MitmArgs {
    /// Address to bind the proxy on (Xentry connects here instead of to the
    /// real VCI).
    #[arg(long)]
    pub bind: SocketAddr,
    /// Real upstream VCI address.
    #[arg(long)]
    pub upstream: SocketAddr,
    /// Forward translated frames to a meru-analyzer TCP endpoint.
    #[arg(long, value_name = "HOST:PORT")]
    pub analyzer_tcp: Option<SocketAddr>,
    /// Also print every event to stdout.
    #[arg(long, default_value_t = false)]
    pub println: bool,
}

/// Fan-out sink that forwards each event to a list of inner sinks.
struct FanoutSink {
    inner: Vec<Arc<dyn MitmSink>>,
}

impl std::fmt::Debug for FanoutSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FanoutSink")
            .field("inner_count", &self.inner.len())
            .finish()
    }
}

impl MitmSink for FanoutSink {
    fn record(&self, ev: &meru_doip_mitm::MitmEvent) {
        for s in &self.inner {
            s.record(ev);
        }
    }
}

/// Run the DoIP MitM proxy.
pub async fn run(args: MitmArgs) -> Result<()> {
    let mut sinks: Vec<Arc<dyn MitmSink>> = Vec::new();
    if args.println {
        sinks.push(Arc::new(PrintlnSink));
    }
    if let Some(addr) = args.analyzer_tcp {
        let stream = TcpStream::connect(addr).await?;
        info!(analyzer = %addr, "connected to meru-analyzer");
        sinks.push(WireFormatSink::new(stream));
    }
    if sinks.is_empty() {
        // Without any sink the proxy still relays traffic, but nothing is
        // logged. Most users want at least println.
        sinks.push(Arc::new(PrintlnSink));
    }
    let sink = Arc::new(FanoutSink { inner: sinks });

    let cfg = MitmConfig::new(args.bind, args.upstream);
    info!(?cfg, "starting DoIP MitM proxy");
    run_proxy(cfg, sink).await?;
    Ok(())
}
