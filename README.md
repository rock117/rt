# rt — HTTP Request Timing Analyzer

A CLI tool to analyze HTTP request timing in detail, including DNS resolution, TCP connection, TLS handshake, TTFB, content transfer, ICMP ping, and network traceroute.

## Features

- **Two modes**: bare domain (DNS + Ping + Traceroute) and URL (full HTTP timing)
- **HTTP/2 support**: ALPN negotiation, auto fallback to HTTP/1.1
- **Per-phase timing**: DNS, TCP connect, TLS handshake, TTFB, content transfer
- **TLS certificate chain**: full chain display (Leaf → Intermediate → Root)
- **DNS detail**: all resolved IPs, CNAME chain, query time
- **DNS server comparison**: compare System / Google(8.8.8.8) / Cloudflare(1.1.1.1)
- **ICMP ping**: min/avg/max latency and packet loss
- **Traceroute**: ICMP / UDP / TCP protocols
- **Multiple requests** with min/avg/max statistics
- **Real-time progress** indicators
- **Colored terminal** output

## Usage

### Bare Domain Mode (DNS + Ping + Traceroute)

```bash
# DNS lookup + ICMP ping + traceroute
rt www.baidu.com

# DNS detail with CNAME chain
rt www.baidu.com --no-trace

# Compare DNS across multiple servers
rt www.baidu.com --dns

# Custom ping count
rt www.baidu.com -p 10
```

### URL Mode (Full HTTP Timing)

```bash
# Full timing analysis (shows HTTP/2 or HTTP/1.1)
rt https://www.baidu.com

# Skip traceroute
rt https://www.baidu.com --no-trace

# Multiple requests with summary statistics
rt https://www.baidu.com -n 5

# Custom HTTP method
rt https://example.com --http-method POST
```

### Traceroute Options

```bash
# Protocol selection
rt www.baidu.com -m icmp
rt www.baidu.com -m udp
rt www.baidu.com -m tcp

# Limit hops
rt www.baidu.com --max-hops 10
```

## Example Output

### Bare Domain

```
DNS Results for www.baidu.com

── DNS ──────────────────────────────────────────
  CNAME Chain             www.baidu.com -> www.a.shifen.com.
  Resolved IPs            183.2.172.177
  Query Time              6.0 ms

── Ping ──────────────────────────────────────── (4 pings)
  Min                     24.6 ms
  Avg                     29.8 ms
  Max                     40.7 ms
  Packet Loss             0% (0 of 4 lost)

── Traceroute (tcp) ────────────────────────────
  Hop  IP                 RTT
    1  183.2.172.177      2.0 ms
```

### Full HTTP Timing

```
HTTPPing Results for https://www.baidu.com (183.2.172.177)

── Timing ──────────────────────────────────────
  DNS Lookup              114.4 ms
  TCP Connect              44.2 ms
  TLS Handshake            82.6 ms    TLS 1.2, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
  Server Processing (TTFB) 28.0 ms
  Content Transfer          4.0 ms    28.8 KB
──────────────────────────────────────────────────
  Total                   115.4 ms
  Status: 200 OK HTTP/1.1

── TLS Certificate Chain ────────────────────────
  [1/3] Leaf baidu.com
     Issuer: GlobalSign RSA OV SSL CA 2018
     Expires: Mon, 10 Aug 2026 07:01:01 +0000

  [2/3] Intermediate 1 GlobalSign RSA OV SSL CA 2018
     Issuer: GlobalSign
     Expires: Tue, 21 Nov 2028 00:00:00 +0000

  [3/3] Root GlobalSign
     Issuer: GlobalSign Root CA
     Expires: Fri, 28 Jan 2028 12:00:00 +0000
```

### DNS Server Comparison

```
── DNS Server Comparison ────────────────────────
  System (auto)           33.2 ms
                          183.2.172.177
  Google (8.8.8.8)        223.5 ms
                          103.235.46.102, 103.235.46.115
  Cloudflare (1.1.1.1)    Error: DNS lookup failed
```

## Options

```
rt [OPTIONS] <TARGET>

Arguments:
  <TARGET>                 URL or domain

Options:
  -m, --method <METHOD>    Traceroute protocol: tcp|udp|icmp [default: tcp]
      --no-trace           Skip traceroute
      --max-hops <N>       Max traceroute hops [default: 30]
      --timeout <MS>       Per-hop timeout in ms [default: 1000]
      --queries <N>        Queries per hop [default: 3]
  -n, --count <N>          Number of HTTP requests [default: 1]
      --http-method <M>    HTTP method [default: GET]
  -p, --ping-count <N>     Number of ICMP pings [default: 4]
      --dns                Compare DNS across multiple servers
  -h, --help               Show help
  -V, --version            Show version
```

## Install

```bash
cargo install --path .
```

## Build

```bash
cargo build --release
```
