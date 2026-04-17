use std::io::Read;
use std::net::IpAddr;
use std::process::{Command, Stdio};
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

/// Read from a process stdout, converting bytes to String.
/// On Windows, decodes GBK/CP936 to UTF-8; on other platforms uses lossy UTF-8.
fn read_line_lossy(reader: &mut dyn Read, buf: &mut Vec<u8>) -> Option<String> {
    buf.clear();
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => {
                if buf.is_empty() {
                    return None;
                }
                return Some(decode_bytes(buf));
            }
            Ok(_) => {
                if byte[0] == b'\n' {
                    return Some(decode_bytes(buf));
                }
                buf.push(byte[0]);
            }
            Err(_) => {
                if buf.is_empty() {
                    return None;
                }
                return Some(decode_bytes(buf));
            }
        }
    }
}

fn decode_bytes(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => {
            let (cow, _encoding, _had_errors) = encoding_rs::GBK.decode(bytes);
            cow.into_owned()
        }
    }
}

/// Windows: stream `tracert` output, show each hop in real-time.
fn run_tracert(dest_ip: IpAddr, max_hops: u8, timeout_ms: u64) -> Result<TraceResult> {
    let ip_str = dest_ip.to_string();
    let mut child = Command::new("tracert")
        .args([
            "-h", &max_hops.to_string(),
            "-w", &timeout_ms.to_string(),
            "-d",
            &ip_str,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("Failed to run tracert")?;

    let mut stdout = child.stdout.take().context("no stdout")?;
    let mut hops = Vec::new();
    let mut buf = Vec::with_capacity(1024);
    let start = std::time::Instant::now();

    loop {
        match read_line_lossy(&mut stdout, &mut buf) {
            Some(line) => {
                let trimmed = line.trim().to_string();
                if trimmed.is_empty() {
                    continue;
                }

                let hop_num = hops.len() + 1;
                let elapsed = start.elapsed().as_secs();
                let pct = ((hop_num as f64 / max_hops as f64) * 100.0).min(100.0) as u8;

                eprint!("\r\x1b[K  [{:>3}%] {:>2}s  {}\n", pct, elapsed, trimmed);

                if let Some(hop) = parse_tracert_line(&trimmed) {
                    hops.push(hop);
                }
            }
            None => break,
        }
    }

    eprint!("\r\x1b[K  [100%] {:>2}s  Done.\n", start.elapsed().as_secs());

    let _ = child.wait();
    Ok(TraceResult { hops })
}

fn parse_tracert_line(line: &str) -> Option<HopInfo> {
    let line = line.trim();
    if line.is_empty() || !line.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }

    let (ttl_str, rest) = line.split_once(|c: char| !c.is_ascii_digit()).unwrap_or((line, ""));
    let ttl: u8 = ttl_str.trim().parse().ok()?;
    if ttl == 0 {
        return None;
    }

    let rest = rest.trim();
    let is_timeout = rest.contains("Request timed out")
        || rest.contains("请求超时")
        || rest.contains("*");

    if is_timeout {
        return Some(HopInfo {
            ttl,
            queries: vec![QueryInfo {
                ip: None,
                rtt: Duration::ZERO,
            }],
        });
    }

    let parts: Vec<&str> = rest.split_whitespace().collect();
    let ip = parts.last().map(|s| s.to_string());
    let rtt = parse_rtt_values(&parts);

    Some(HopInfo {
        ttl,
        queries: vec![QueryInfo { ip, rtt }],
    })
}

fn parse_rtt_values(parts: &[&str]) -> Duration {
    let mut rtts = Vec::new();
    let mut i = 0;
    while i + 1 < parts.len() {
        if parts[i + 1] == "ms" || parts[i + 1].starts_with("ms") {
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

/// Unix/macOS: stream `traceroute` output.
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
        TraceMethod::Tcp => { args.push("-T".to_string()); }
        TraceMethod::Udp => {}
        TraceMethod::Icmp => { args.push("-I".to_string()); }
    }

    args.push(ip_str);

    let mut child = Command::new("traceroute")
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("Failed to run traceroute. Is it installed?")?;

    let mut stdout = child.stdout.take().context("no stdout")?;
    let mut hops = Vec::new();
    let mut buf = Vec::with_capacity(1024);
    let start = std::time::Instant::now();
    let mut is_first = true;

    loop {
        match read_line_lossy(&mut stdout, &mut buf) {
            Some(line) => {
                let trimmed = line.trim().to_string();
                if trimmed.is_empty() {
                    continue;
                }

                if is_first {
                    is_first = false;
                    eprint!("  {}\n", trimmed);
                    continue;
                }

                let hop_num = hops.len() + 1;
                let elapsed = start.elapsed().as_secs();
                let pct = ((hop_num as f64 / max_hops as f64) * 100.0).min(100.0) as u8;

                eprint!("\r\x1b[K  [{:>3}%] {:>2}s  {}\n", pct, elapsed, trimmed);

                if let Some(hop) = parse_unix_hop(&trimmed) {
                    hops.push(hop);
                }
            }
            None => break,
        }
    }

    eprint!("\r\x1b[K  [100%] {:>2}s  Done.\n", start.elapsed().as_secs());

    let _ = child.wait();
    Ok(TraceResult { hops })
}

fn parse_unix_hop(line: &str) -> Option<HopInfo> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }

    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.is_empty() {
        return None;
    }

    let ttl: u8 = parts[0].parse().ok()?;

    if parts.len() >= 2 && parts[1] == "*" {
        return Some(HopInfo {
            ttl,
            queries: vec![QueryInfo {
                ip: None,
                rtt: Duration::ZERO,
            }],
        });
    }

    let ip = if parts.len() >= 3 {
        let paren = parts[2];
        if paren.starts_with('(') && paren.ends_with(')') {
            Some(paren[1..paren.len() - 1].to_string())
        } else {
            Some(parts[1].to_string())
        }
    } else {
        None
    };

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

    Some(HopInfo {
        ttl,
        queries: vec![QueryInfo { ip, rtt: avg_rtt }],
    })
}
