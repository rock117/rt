# rt — HTTP Request Timing Analyzer

A CLI tool to analyze HTTP request timing in detail, including DNS resolution, TCP connection, TLS handshake, TTFB, content transfer, and network traceroute.

## Features

- Per-phase timing: DNS, TCP connect, TLS handshake, TTFB, content transfer
- TLS certificate details: protocol version, cipher suite, subject, issuer, expiry
- Traceroute with ICMP / UDP / TCP protocols
- Multiple requests with min/avg/max statistics
- Colored terminal output
- Real-time progress indicators

## Usage

```bash
# Basic usage
rt www.baidu.com
rt https://www.google.com

# Skip traceroute
rt www.baidu.com --no-trace

# Multiple requests with summary
rt www.baidu.com -n 5

# Traceroute protocol
rt www.baidu.com -m icmp
rt www.baidu.com -m udp
rt www.baidu.com -m tcp

# Limit traceroute hops
rt www.baidu.com --max-hops 10
```

## Options

```
rt [OPTIONS] <TARGET>

Arguments:
  <TARGET>  URL or domain (e.g. https://example.com or example.com)

Options:
  -m, --method <METHOD>     Traceroute protocol: tcp|udp|icmp [default: tcp]
      --no-trace            Skip traceroute
      --max-hops <N>        Max traceroute hops [default: 30]
      --timeout <MS>        Per-hop timeout in ms [default: 1000]
      --queries <N>         Queries per hop [default: 3]
  -n, --count <N>           Number of requests [default: 1]
      --http-method <METHOD> HTTP method [default: GET]
  -h, --help                Show help
  -V, --version             Show version
```

## Install

```bash
cargo install --path .
```

## Build

```bash
cargo build --release
```
