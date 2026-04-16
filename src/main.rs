mod cli;
mod output;
mod timing;
mod trace;

use anyhow::Result;
use clap::Parser;
use owo_colors::OwoColorize;

#[tokio::main]
async fn main() -> Result<()> {
    let args = cli::Cli::parse();

    // Run timing measurement(s)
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

    // Print summary for multiple requests
    if results.len() > 1 {
        print_summary(&results);
    }

    // Run traceroute
    if !args.no_trace {
        if let Some(ip) = results.first().map(|r| r.ip_address) {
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

            match tokio::task::spawn_blocking(move || {
                trace::run_traceroute(ip, &method, max_hops, timeout, queries)
            })
            .await
            {
                Ok(Ok(trace_result)) => {
                    output::print_traceroute(&trace_result, &method_str);
                }
                Ok(Err(e)) => {
                    eprintln!("{} Traceroute failed: {}", "Error:".red().bold(), e);
                }
                Err(e) => {
                    eprintln!("{} Traceroute task failed: {}", "Error:".red().bold(), e);
                }
            }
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
