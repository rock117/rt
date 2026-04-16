use std::net::IpAddr;
use std::time::Duration;

use anyhow::Result;

pub struct PingResult {
    pub rtts: Vec<Duration>,
    pub lost: u8,
    pub sent: u8,
}

impl PingResult {
    pub fn min(&self) -> Option<Duration> {
        self.rtts.iter().copied().min()
    }
    pub fn max(&self) -> Option<Duration> {
        self.rtts.iter().copied().max()
    }
    pub fn avg(&self) -> Option<Duration> {
        if self.rtts.is_empty() {
            return None;
        }
        Some(self.rtts.iter().sum::<Duration>() / self.rtts.len() as u32)
    }
    pub fn loss_percent(&self) -> f64 {
        if self.sent == 0 {
            return 0.0;
        }
        (self.lost as f64 / self.sent as f64) * 100.0
    }
}

pub async fn run_ping(target: IpAddr, count: u8) -> Result<PingResult> {
    // Try surge-ping first; on Windows without admin, fall back to system ping
    match run_surge_ping(target, count).await {
        Ok(result) => Ok(result),
        Err(_) if cfg!(target_os = "windows") => run_system_ping(target, count),
        Err(e) => Err(e),
    }
}

async fn run_surge_ping(target: IpAddr, count: u8) -> Result<PingResult> {
    use surge_ping::Client;
    use surge_ping::Config;
    use surge_ping::PingIdentifier;

    let client = Client::new(&Config::default())?;
    let ident = PingIdentifier(0x42);
    let mut pinger: surge_ping::Pinger = client.pinger(target, ident).await;
    pinger.timeout(Duration::from_secs(1));

    let mut rtts = Vec::new();
    let mut lost = 0u8;

    for seq in 0..count {
        let payload = [0u8; 56];
        match pinger.ping(surge_ping::PingSequence(seq as u16), &payload).await {
            Ok((_reply, duration)) => {
                rtts.push(duration);
            }
            Err(_) => {
                lost += 1;
            }
        }
    }

    Ok(PingResult {
        rtts,
        lost,
        sent: count,
    })
}

fn run_system_ping(target: IpAddr, count: u8) -> Result<PingResult> {
    let output = std::process::Command::new("ping")
        .args(["-n", &count.to_string(), &target.to_string()])
        .output()?;

    if !output.status.success() {
        anyhow::bail!("ping command failed");
    }

    let text = String::from_utf8_lossy(&output.stdout);
    parse_system_ping_output(&text, count)
}

fn parse_system_ping_output(text: &str, sent: u8) -> Result<PingResult> {
    let mut rtts = Vec::new();
    let mut lost = 0u8;

    for line in text.lines() {
        let line = line.trim();
        // Windows: "Reply from 8.8.8.8: bytes=32 time=1ms TTL=116"
        if line.starts_with("Reply from") {
            if let Some(time_part) = line.split("time=").nth(1) {
                let ms_str: String = time_part
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '.')
                    .collect();
                if let Ok(ms) = ms_str.parse::<f64>() {
                    rtts.push(Duration::from_secs_f64(ms / 1000.0));
                }
            }
        }
        // Windows: "Request timed out."
        if line.starts_with("Request timed out") {
            lost += 1;
        }
        // Unix: "64 bytes from ...: icmp_seq=1 ttl=64 time=0.5 ms"
        if line.contains("time=") && line.contains("icmp_seq") {
            if let Some(time_part) = line.split("time=").nth(1) {
                let ms_str: String = time_part
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '.')
                    .collect();
                if let Ok(ms) = ms_str.parse::<f64>() {
                    rtts.push(Duration::from_secs_f64(ms / 1000.0));
                }
            }
        }
    }

    Ok(PingResult {
        rtts,
        lost,
        sent,
    })
}
