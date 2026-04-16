use std::net::IpAddr;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result};

use crate::cli::TraceMethod;

pub struct TraceResult {
    pub hops: Vec<HopInfo>,
}

pub struct HopInfo {
    pub ttl: u8,
    pub queries: Vec<QueryInfo>,
}

pub struct QueryInfo {
    pub ip: Option<String>,
    pub rtt: Duration,
}

/// Run traceroute to the given IP address using the system traceroute command.
/// On Windows: `tracert`
/// On Linux/macOS: `traceroute`
pub fn run_traceroute(
    dest_ip: IpAddr,
    method: &TraceMethod,
    max_hops: u8,
    timeout_ms: u64,
    _queries: u8,
) -> Result<TraceResult> {
    if cfg!(target_os = "windows") {
        run_tracert(dest_ip, max_hops, timeout_ms)
    } else {
        run_traceroute_unix(dest_ip, method, max_hops, timeout_ms)
    }
}

/// Windows: use `tracert` command.
/// Output format:
///   1    <1 ms    <1 ms    <1 ms  192.168.1.1
///   2     1 ms     1 ms     1 ms  10.0.0.1
///   3     *        *        *     Request timed out.
fn run_tracert(dest_ip: IpAddr, max_hops: u8, timeout_ms: u64) -> Result<TraceResult> {
    let ip_str = dest_ip.to_string();
    let output = Command::new("tracert")
        .args([
            "-h", &max_hops.to_string(),
            "-w", &timeout_ms.to_string(),
            "-d", // don't resolve hostnames (faster)
            &ip_str,
        ])
        .output()
        .context("Failed to run tracert. Is it available on this system?")?;

    if !output.status.success() {
        anyhow::bail!(
            "tracert failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let text = String::from_utf8_lossy(&output.stdout);
    parse_tracert_output(&text)
}

/// Parse Windows tracert output.
fn parse_tracert_output(text: &str) -> Result<TraceResult> {
    let mut hops = Vec::new();

    for line in text.lines() {
        let line = line.trim();
        // Match lines like: "1    <1 ms    <1 ms    <1 ms  192.168.1.1"
        // or: "3     *        *        *     Request timed out."
        let Some(_rest) = line.strip_prefix(|c: char| c.is_ascii_digit()) else {
            continue;
        };

        // Consume all leading digits for multi-digit TTLs
        let (ttl_str, rest) = line.split_once(|c: char| !c.is_ascii_digit()).unwrap_or((line, ""));
        let ttl: u8 = ttl_str.trim().parse().unwrap_or(0);
        if ttl == 0 {
            continue;
        }

        let rest = rest.trim();
        let is_timeout = rest.contains("Request timed out") || rest.contains("*");

        if is_timeout {
            hops.push(HopInfo {
                ttl,
                queries: vec![QueryInfo {
                    ip: None,
                    rtt: Duration::ZERO,
                }],
            });
            continue;
        }

        // Parse RTT values and IP
        // Format: "<1 ms    <1 ms    <1 ms  192.168.1.1"
        // or: "1 ms     1 ms     1 ms  10.0.0.1"
        let parts: Vec<&str> = rest.split_whitespace().collect();
        let ip = parts.last().map(|s| s.to_string());
        let rtt = parse_rtt_values(&parts);

        hops.push(HopInfo {
            ttl,
            queries: vec![QueryInfo { ip, rtt }],
        });
    }

    Ok(TraceResult { hops })
}

/// Parse RTT values from parts like ["<1", "ms", "<1", "ms", "<1", "ms", "192.168.1.1"]
/// Returns the average of valid RTT values.
fn parse_rtt_values(parts: &[&str]) -> Duration {
    let mut rtts = Vec::new();
    let mut i = 0;
    while i + 1 < parts.len() {
        if parts[i + 1] == "ms" {
            let val_str = parts[i].replace('<', "");
            if let Ok(val) = val_str.parse::<f64>() {
                rtts.push(val);
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    if rtts.is_empty() {
        return Duration::ZERO;
    }
    let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
    Duration::from_secs_f64(avg / 1000.0)
}

/// Unix/macOS: use `traceroute` command.
fn run_traceroute_unix(
    dest_ip: IpAddr,
    method: &TraceMethod,
    max_hops: u8,
    timeout_ms: u64,
) -> Result<TraceResult> {
    let ip_str = dest_ip.to_string();

    let mut args = vec![
        "-m".to_string(),
        max_hops.to_string(),
        "-w".to_string(),
        (timeout_ms / 1000).max(1).to_string(),
    ];

    match method {
        TraceMethod::Tcp => {
            args.push("-T".to_string());
        }
        TraceMethod::Udp => {
            // Default mode
        }
        TraceMethod::Icmp => {
            args.push("-I".to_string());
        }
    }

    args.push(ip_str);

    let output = Command::new("traceroute")
        .args(&args)
        .output()
        .context("Failed to run traceroute. Is it installed?")?;

    if !output.status.success() {
        anyhow::bail!(
            "traceroute failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let text = String::from_utf8_lossy(&output.stdout);
    parse_traceroute_unix_output(&text)
}

/// Parse Unix traceroute output.
/// Format: " 1  gateway (192.168.1.1)  0.543 ms  0.451 ms  0.389 ms"
/// or: " 3  * * *"
fn parse_traceroute_unix_output(text: &str) -> Result<TraceResult> {
    let mut hops = Vec::new();

    for line in text.lines().skip(1) {
        // Skip first line (header)
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }

        let ttl: u8 = match parts[0].parse() {
            Ok(v) => v,
            Err(_) => continue,
        };

        // Check for timeout: "3  * * *"
        if parts.len() >= 2 && parts[1] == "*" {
            hops.push(HopInfo {
                ttl,
                queries: vec![QueryInfo {
                    ip: None,
                    rtt: Duration::ZERO,
                }],
            });
            continue;
        }

        // Parse: "1  gateway (192.168.1.1)  0.543 ms  0.451 ms  0.389 ms"
        let ip = if parts.len() >= 3 {
            let paren = parts[2];
            if paren.starts_with('(') && paren.ends_with(')') {
                Some(paren[1..paren.len() - 1].to_string())
            } else {
                // Sometimes format is: "1  192.168.1.1  0.543 ms ..."
                Some(parts[1].to_string())
            }
        } else {
            None
        };

        // Extract RTT values
        let mut rtts = Vec::new();
        for part in &parts {
            if part.ends_with("ms") {
                let val_str = part.trim_end_matches("ms");
                if let Ok(val) = val_str.parse::<f64>() {
                    rtts.push(Duration::from_secs_f64(val / 1000.0));
                }
            }
        }

        let avg_rtt = if rtts.is_empty() {
            Duration::ZERO
        } else {
            rtts.iter().sum::<Duration>() / rtts.len() as u32
        };

        hops.push(HopInfo {
            ttl,
            queries: vec![QueryInfo { ip, rtt: avg_rtt }],
        });
    }

    Ok(TraceResult { hops })
}
