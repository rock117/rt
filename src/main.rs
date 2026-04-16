mod cli;
mod output;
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
        // Bare domain: DNS lookup + traceroute only
        run_ping_mode(&args).await
    } else {
        // URL: full HTTP timing + traceroute
        run_http_mode(&args).await
    }
}

/// Bare domain mode: DNS lookup + traceroute, no HTTP request.
async fn run_ping_mode(args: &cli::Cli) -> Result<()> {
    eprint!("\r\x1b[K  {}", format!("Resolving DNS for {}...", args.target));

    let t0 = std::time::Instant::now();
    let ip = timing::dns_lookup(args.target.trim()).await?;
    let dns_time = t0.elapsed();

    eprint!("\r\x1b[K");
    println!();
    println!(
        "{} {} {}",
        "DNS Results for".bright_white().bold(),
        args.target.bright_cyan().bold(),
        format!("({})", ip).bright_black()
    );
    println!();

    let section = "─".repeat(50);
    println!(
        "{} {}",
        "── DNS".bright_blue().bold(),
        section.bright_black()
    );
    println!(
        "  {:<24} {}",
        "Resolved IP".bright_white(),
        ip.to_string().bright_cyan()
    );
    println!(
        "  {:<24} {:.1} ms",
        "DNS Lookup Time".bright_white(),
        dns_time.as_secs_f64() * 1000.0
    );
    println!("{}", section.bright_black());
    println!();

    // Traceroute
    if !args.no_trace {
        run_traceroute(ip, args)?;
    }

    Ok(())
}

/// URL mode: full HTTP timing + TLS + traceroute.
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

    // Traceroute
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
