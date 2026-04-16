mod cli;
mod output;
mod ping;
mod timing;
mod trace;

use std::net::IpAddr;

use anyhow::Result;
use clap::Parser;
use owo_colors::OwoColorize;

fn is_bare_domain(target: &str) -> bool {
    !target.starts_with("http://") && !target.starts_with("https://")
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = cli::Cli::parse();

    if is_bare_domain(&args.target) {
        run_ping_mode(&args).await
    } else {
        run_http_mode(&args).await
    }
}

/// Bare domain mode: DNS + Ping + Traceroute
async fn run_ping_mode(args: &cli::Cli) -> Result<()> {
    eprint!("\r\x1b[K  {}", format!("Resolving DNS for {}...", args.target));

    let detail = timing::dns_lookup_detail(args.target.trim()).await?;

    eprint!("\r\x1b[K");
    println!();
    println!(
        "{} {}",
        "DNS Results for".bright_white().bold(),
        args.target.bright_cyan().bold()
    );
    println!();

    let section = "─".repeat(50);
    println!(
        "{} {}",
        "── DNS".bright_blue().bold(),
        section.bright_black()
    );

    if !detail.cname_chain.is_empty() {
        println!(
            "  {:<24} {}",
            "CNAME Chain".bright_white(),
            detail.cname_chain.first().unwrap().bright_cyan()
        );
        for entry in detail.cname_chain.iter().skip(1) {
            println!("  {:<24} {}", "", entry.bright_cyan());
        }
    }

    for (i, addr) in detail.addresses.iter().enumerate() {
        let label = if i == 0 {
            "Resolved IPs".to_string()
        } else {
            String::new()
        };
        let ip_colored = if addr.is_ipv4() {
            addr.to_string().bright_white().to_string()
        } else {
            addr.to_string().bright_cyan().to_string()
        };
        println!("  {:<24} {}", label.bright_white(), ip_colored);
    }

    println!(
        "  {:<24} {:.1} ms",
        "Query Time".bright_white(),
        detail.query_time.as_secs_f64() * 1000.0
    );
    println!("{}", section.bright_black());
    println!();

    // DNS server comparison
    if args.dns {
        run_dns_comparison(args, &detail).await?;
    }

    // ICMP Ping
    if let Some(ip) = detail.addresses.first() {
        eprint!("\r\x1b[K  {}", format!("Pinging {} ({} packets)...", ip, args.ping_count));
        match ping::run_ping(*ip, args.ping_count).await {
            Ok(ping_result) => {
                eprint!("\r\x1b[K");
                output::print_ping(&args.target, &ping_result);
            }
            Err(e) => {
                eprint!("\r\x1b[K");
                eprintln!("  {} Ping skipped: {}", "⚠".yellow(), e);
            }
        }
    }

    // Traceroute
    if !args.no_trace {
        if let Some(ip) = detail.addresses.first() {
            run_traceroute(*ip, args)?;
        }
    }

    Ok(())
}

/// DNS server comparison
async fn run_dns_comparison(args: &cli::Cli, system_detail: &timing::DnsDetail) -> Result<()> {
    let servers = vec![
        ("Google", "8.8.8.8"),
        ("Cloudflare", "1.1.1.1"),
    ];

    let mut comparisons = vec![timing::DnsComparison {
        server_label: "System".to_string(),
        server_ip: "auto".to_string(),
        result: Ok(system_detail.clone()),
    }];

    // Query each DNS server concurrently
    let mut handles = Vec::new();
    for (label, ip) in servers {
        let host = args.target.trim().to_string();
        handles.push(tokio::spawn(async move {
            timing::DnsComparison {
                server_label: label.to_string(),
                server_ip: ip.to_string(),
                result: timing::dns_lookup_from_server(&host, ip).await,
            }
        }));
    }

    for handle in handles {
        comparisons.push(handle.await?);
    }

    output::print_dns_comparison(&comparisons);
    Ok(())
}

/// URL mode: full HTTP timing + TLS + traceroute
async fn run_http_mode(args: &cli::Cli) -> Result<()> {
    let mut results = Vec::new();
    for i in 0..args.count {
        if args.count > 1 {
            println!(
                "{}",
                format!("--- Request {} of {} ---", i + 1, args.count)
                    .bright_yellow()
                    .bold()
            );
        }

        match timing::measure(&args.target, &args.http_method).await {
            Ok(result) => {
                output::print_timing(&args.target, &result);

                if let Some(ref tls_info) = result.tls_info {
                    output::print_tls_info(tls_info);
                }

                results.push(result);
            }
            Err(e) => {
                eprintln!("{} {}", "Error:".red().bold(), e);
                return Err(e);
            }
        }
    }

    if results.len() > 1 {
        print_summary(&results);
    }

    if !args.no_trace {
        if let Some(ip) = results.first().map(|r| r.ip_address) {
            run_traceroute(ip, args)?;
        }
    }

    Ok(())
}

fn run_traceroute(ip: IpAddr, args: &cli::Cli) -> Result<()> {
    eprintln!(
        "  {} Traceroute to {} (max {} hops, this may take a while)...",
        "→".bright_blue(),
        ip.to_string().bright_white(),
        args.max_hops
    );

    let method = args.method.clone();
    let max_hops = args.max_hops;
    let timeout = args.timeout;
    let queries = args.queries;
    let method_str = method.to_string();

    match std::thread::scope(|s| {
        s.spawn(|| trace::run_traceroute(ip, &method, max_hops, timeout, queries))
            .join()
            .unwrap()
    }) {
        Ok(trace_result) => {
            output::print_traceroute(&trace_result, &method_str);
        }
        Err(e) => {
            eprintln!("{} Traceroute failed: {}", "Error:".red().bold(), e);
        }
    }

    Ok(())
}

fn print_summary(results: &[timing::TimingResult]) {
    let section = "─".repeat(48);
    println!(
        "{} {}",
        "── Summary".bright_blue().bold(),
        section.bright_black()
    );

    let dns: Vec<_> = results.iter().map(|r| r.dns_lookup).collect();
    let tcp: Vec<_> = results.iter().map(|r| r.tcp_connect).collect();
    let ttfb: Vec<_> = results.iter().map(|r| r.ttfb).collect();
    let total: Vec<_> = results.iter().map(|r| r.total).collect();

    print_stat_line("DNS Lookup", &dns);
    print_stat_line("TCP Connect", &tcp);
    print_stat_line("TTFB", &ttfb);
    print_stat_line("Total", &total);
    println!();
}

fn print_stat_line(label: &str, values: &[std::time::Duration]) {
    if values.is_empty() {
        return;
    }
    let min = values.iter().min().unwrap();
    let max = values.iter().max().unwrap();
    let avg: std::time::Duration = values.iter().sum::<std::time::Duration>() / values.len() as u32;

    println!(
        "  {:<20} min={:>8.1}  avg={:>8.1}  max={:>8.1} ms",
        label.bright_white(),
        min.as_secs_f64() * 1000.0,
        avg.as_secs_f64() * 1000.0,
        max.as_secs_f64() * 1000.0
    );
}
