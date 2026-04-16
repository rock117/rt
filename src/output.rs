use std::net::IpAddr;
use std::time::Duration;

use owo_colors::OwoColorize;

use crate::timing::{DnsComparison, TimingResult, TlsInfo};
use crate::trace::TraceResult;

pub fn print_timing(target: &str, result: &TimingResult) {
    let ip_str = format_ip(result.ip_address);
    println!();
    println!(
        "{} {} {}",
        "HTTPPing Results for".bright_white().bold(),
        target.bright_cyan().bold(),
        format!("({})", ip_str).bright_black()
    );
    println!();

    let section = "─".repeat(50);
    println!(
        "{} {}",
        "── Timing".bright_blue().bold(),
        section.bright_black()
    );
    print_phase("DNS Lookup", result.dns_lookup, None);
    print_phase("TCP Connect", result.tcp_connect, None);

    if let Some(tls_dur) = result.tls_handshake {
        let tls_note = result.tls_info.as_ref().map(|info| {
            format!("{}, {}", info.protocol_version, info.cipher_suite)
        });
        print_phase("TLS Handshake", tls_dur, tls_note.as_deref());
    }

    print_phase(
        "Server Processing (TTFB)",
        result.ttfb,
        None,
    );
    print_phase(
        "Content Transfer",
        result.content_transfer,
        Some(&format_bytes(result.body_size)),
    );

    println!("{}", section.bright_black());
    print_phase("Total", result.total, None);

    let status_text = format!("{} {}", result.status_code, status_name(result.status_code));
    if result.status_code < 400 {
        println!("  {} {} {}", "Status:".bright_white(), status_text.green(), result.http_version.bright_black());
    } else {
        println!("  {} {} {}", "Status:".bright_white(), status_text.red(), result.http_version.bright_black());
    }
    println!();
}

pub fn print_tls_info(info: &TlsInfo) {
    let section = "─".repeat(46);
    println!(
        "{} {}",
        "── TLS Certificate Chain".bright_blue().bold(),
        section.bright_black()
    );

    let total = info.peer_certificates.len();
    if total == 0 {
        println!("  {}", "No certificate information available".yellow());
        println!();
        return;
    }

    for (i, cert) in info.peer_certificates.iter().enumerate() {
        let cert_str = format_cert_summary(cert.as_ref());
        let role = if i == 0 {
            "Leaf".to_string()
        } else if i == total - 1 {
            "Root".to_string()
        } else {
            format!("Intermediate {}", i)
        };

        println!(
            "  {} {} {}",
            format!("[{}/{}]", i + 1, total).bright_black(),
            role.bright_yellow(),
            cert_str.subject.cyan()
        );
        println!(
            "  {}   {} {}",
            "",
            "Issuer:".bright_white(),
            cert_str.issuer.bright_black()
        );
        if let Some(ref expiry) = cert_str.not_after {
            println!(
                "  {}   {} {}",
                "",
                "Expires:".bright_white(),
                expiry.bright_white()
            );
        }
        if i < total - 1 {
            println!();
        }
    }

    println!();
}

pub fn print_dns_comparison(comparisons: &[DnsComparison]) {
    let section = "─".repeat(50);
    println!(
        "{} {}",
        "── DNS Server Comparison".bright_blue().bold(),
        section.bright_black()
    );

    for comp in comparisons {
        let server_display = format!("{} ({})", comp.server_label, comp.server_ip);
        match &comp.result {
            Ok(detail) => {
                let ips: Vec<String> = detail.addresses.iter().map(|ip| ip.to_string()).collect();
                let ips_str = ips.join(", ");
                println!(
                    "  {:<24} {:.1} ms",
                    server_display.bright_white(),
                    detail.query_time.as_secs_f64() * 1000.0
                );
                println!(
                    "  {:<24} {}",
                    "",
                    ips_str.cyan()
                );
            }
            Err(e) => {
                println!(
                    "  {:<24} {}",
                    server_display.bright_white(),
                    format!("Error: {}", e).red()
                );
            }
        }
    }

    println!("{}", section.bright_black());
    println!();
}

pub fn print_ping(_target: &str, result: &crate::ping::PingResult) {
    let section = "─".repeat(46);
    println!(
        "{} {} ({} pings)",
        "── Ping".bright_blue().bold(),
        section.bright_black(),
        result.sent
    );

    if let Some(min) = result.min() {
        println!(
            "  {:<24} {:.1} ms",
            "Min".bright_white(),
            min.as_secs_f64() * 1000.0
        );
    }
    if let Some(avg) = result.avg() {
        println!(
            "  {:<24} {:.1} ms",
            "Avg".bright_white(),
            avg.as_secs_f64() * 1000.0
        );
    }
    if let Some(max) = result.max() {
        println!(
            "  {:<24} {:.1} ms",
            "Max".bright_white(),
            max.as_secs_f64() * 1000.0
        );
    }
    println!(
        "  {:<24} {:.0}% ({} of {} lost)",
        "Packet Loss".bright_white(),
        result.loss_percent(),
        result.lost,
        result.sent
    );
    println!("{}", section.bright_black());
    println!();
}

pub fn print_traceroute(trace: &TraceResult, method: &str) {
    let section = "─".repeat(40);
    println!(
        "{} {} {}",
        "── Traceroute".bright_blue().bold(),
        format!("({})", method).bright_black(),
        section.bright_black()
    );

    // Header
    println!(
        "  {:>3}  {:<18} {}",
        "Hop".bright_white().bold(),
        "IP".bright_white().bold(),
        "RTT".bright_white().bold()
    );

    for hop in &trace.hops {
        let best = best_query(&hop.queries);
        match best {
            Some(q) => {
                let ip_display = q.ip.as_deref().unwrap_or("*");
                let avg_rtt = avg_rtt(&hop.queries);
                let rtt_display = format_duration(avg_rtt);

                if ip_display == "*" {
                    println!(
                        "  {:>3}  {:<18} {}",
                        hop.ttl,
                        "*".bright_black(),
                        "*".bright_black()
                    );
                } else {
                    println!(
                        "  {:>3}  {:<18} {}",
                        hop.ttl,
                        ip_display.bright_white(),
                        rtt_display.green()
                    );
                }
            }
            None => {
                println!(
                    "  {:>3}  {:<18} {}",
                    hop.ttl,
                    "*".bright_black(),
                    "*".bright_black()
                );
            }
        }
    }

    let sep = "─".repeat(60);
    println!("{}", sep.bright_black());
    println!();
}

fn print_phase(label: &str, duration: Duration, note: Option<&str>) {
    let ms = duration.as_secs_f64() * 1000.0;
    let formatted = format!("{:>8.1} ms", ms);

    let colored_duration = if ms < 50.0 {
        formatted.green().to_string()
    } else if ms < 200.0 {
        formatted.yellow().to_string()
    } else {
        formatted.red().to_string()
    };

    match note {
        Some(n) => println!(
            "  {:<24} {}    {}",
            label.bright_white(),
            colored_duration,
            n.bright_black()
        ),
        None => println!(
            "  {:<24} {}",
            label.bright_white(),
            colored_duration
        ),
    }
}

fn format_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => v6.to_string(),
    }
}

fn format_bytes(size: u64) -> String {
    if size < 1024 {
        format!("{} B", size)
    } else if size < 1024 * 1024 {
        format!("{:.1} KB", size as f64 / 1024.0)
    } else {
        format!("{:.1} MB", size as f64 / (1024.0 * 1024.0))
    }
}

fn format_duration(d: Duration) -> String {
    format!("{:.1} ms", d.as_secs_f64() * 1000.0)
}

fn status_name(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    }
}

fn best_query(queries: &[crate::trace::QueryInfo]) -> Option<&crate::trace::QueryInfo> {
    queries
        .iter()
        .find(|q| q.ip.is_some())
        .or_else(|| queries.first())
}

fn avg_rtt(queries: &[crate::trace::QueryInfo]) -> Duration {
    let valid: Vec<_> = queries.iter().filter(|q| q.ip.is_some()).collect();
    if valid.is_empty() {
        return Duration::ZERO;
    }
    let total: Duration = valid.iter().map(|q| q.rtt).sum();
    total / valid.len() as u32
}

struct CertSummary {
    subject: String,
    issuer: String,
    not_after: Option<String>,
}

fn format_cert_summary(der: &[u8]) -> CertSummary {
    match x509_parser::parse_x509_certificate(der) {
        Ok((_, cert)) => {
            let subject = cert
                .subject()
                .iter_common_name()
                .filter_map(|cn| cn.as_str().ok())
                .collect::<Vec<_>>()
                .join(", ");
            let subject = if subject.is_empty() {
                cert.subject().to_string()
            } else {
                subject
            };

            let issuer = cert
                .issuer()
                .iter_common_name()
                .filter_map(|cn| cn.as_str().ok())
                .collect::<Vec<_>>()
                .join(", ");
            let issuer = if issuer.is_empty() {
                cert.issuer().to_string()
            } else {
                issuer
            };

            let not_after = cert.validity().not_after.to_rfc2822().ok();

            CertSummary {
                subject,
                issuer,
                not_after,
            }
        }
        Err(_) => CertSummary {
            subject: "(parse error)".to_string(),
            issuer: "(parse error)".to_string(),
            not_after: None,
        },
    }
}
