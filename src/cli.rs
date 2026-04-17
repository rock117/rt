use clap::Parser;

/// HTTP request timing analyzer with traceroute
#[derive(Parser, Debug)]
#[command(name = "rt", version, about = "Analyze HTTP request timing and network route")]
pub struct Cli {
    /// Target URL or domain (e.g. https://example.com or example.com)
    pub target: String,

    /// Traceroute protocol: tcp | udp | icmp
    #[arg(short = 'm', long, default_value = "tcp")]
    pub method: TraceMethod,

    /// Skip traceroute
    #[arg(long)]
    pub no_trace: bool,

    /// Maximum number of hops for traceroute
    #[arg(long, default_value_t = 30)]
    pub max_hops: u8,

    /// Timeout per hop in milliseconds
    #[arg(long, default_value_t = 30000)]
    pub timeout: u64,

    /// Number of queries per hop
    #[arg(long, default_value_t = 3)]
    pub queries: u8,

    /// Number of requests to make
    #[arg(short = 'n', long, default_value_t = 1)]
    pub count: u8,

    /// HTTP method
    #[arg(long, default_value = "GET")]
    pub http_method: String,

    /// Number of ICMP pings (bare domain mode only)
    #[arg(short = 'p', long, default_value_t = 4)]
    pub ping_count: u8,

    /// Compare DNS resolution across multiple servers
    #[arg(long)]
    pub dns: bool,
}

#[derive(Debug, Clone, clap::ValueEnum)]
pub enum TraceMethod {
    Tcp,
    Udp,
    Icmp,
}

impl std::fmt::Display for TraceMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TraceMethod::Tcp => write!(f, "tcp"),
            TraceMethod::Udp => write!(f, "udp"),
            TraceMethod::Icmp => write!(f, "icmp"),
        }
    }
}
