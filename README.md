# 🛡️ Geo Guardian

A high-performance GeoIP-based access control service written in Go.

This container is intended for use as a **ForwardAuth middleware in Traefik**, enabling geo-location based access control for your applications. See [Traefik ForwardAuth documentation](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/forwardauth/) for integration details.

## 🎯 Overview

This service provides IP-based access control using GeoIP lookups, IP blocklists and local IP allowlisting. It checks incoming requests against:
1. 🏠 Local IP ranges (configurable)
2. 🚫 IP blocklists such as Spamhaus DROP or FireHOL (optional)
3. 🌍 Country codes (configurable)

Requests are allowed, or blocked, if they match either criteria.

## ✨ Why Geo Guardian?

### 🚀 **Easier Than Nginx + GeoIP2**
- **No compilation hassles** - Pre-built Docker containers ready to use
- Nginx with GeoIP2 module requires custom builds or hard-to-find pre-built images
- Drop-in solution without complex module compilation

### 🎛️ **Simpler Than Traefik GeoIP Plugins**
- **Straightforward configuration** with environment variables
- No complex plugin installation or middleware chain configuration
- Clean integration via ForwardAuth middleware

### 🔄 **Automated Database Updates**
- **Easy to keep up-to-date** using MaxMind's official update tools.
- The service checks the database file for modifications every 15 minutes and will hot-reload the database when a new version is detected (no restarts needed). The service itself does not download GeoIP database updates (blocklists, if configured, are the only thing it downloads).
- Use MaxMind's `geoipupdate` utility (or another external mechanism) to perform the actual database downloads and replacements; this service will automatically pick up updated files.

### 📊 **Built-in Observability**
- **Native Prometheus metrics** for [Grafana integration](https://grafana.com/grafana/dashboards/24717-geo-guardian/)
- Per-country, per-host statistics out of the box
- Cache performance monitoring included
- No additional plugins or exporters needed

## 🎁 Features

- ⚡ **Fast GeoIP lookups** with intelligent caching (1000 entries)
- 🔄 **Hot database reloads** without restarts (every 15 minutes)
- 🔒 **Thread-safe** concurrent request handling
- 💾 **Minimal footprint** (~15MB Alpine-based container)
- 🌐 **EU support** with single flag for all European Union countries
- 📈 **Prometheus metrics** for monitoring and alerting
- 🎨 **Flexible blocking** - allowlist or blocklist modes
- 🚫 **IP blocklists** - Spamhaus DROP, FireHOL and any other list of IPs or CIDR ranges, refreshed automatically

## 🗄️ GeoIP Database

This service is designed to run with the free MaxMind GeoLite2 Country database. Download and update instructions are available in MaxMind's documentation: https://support.maxmind.com/knowledge-base/articles/download-and-update-maxmind-databases
You will need a (free) MaxMind account to obtain an account ID and license key before downloading the database.

## 🚫 IP Blocklists

Set `BLOCKLIST_URLS` to deny addresses that appear on public blocklists. Each list is a plain text file with one IP address or CIDR prefix per line (IPv4 and IPv6), or the JSON lines format Spamhaus uses. `#` and `;` comments are ignored.

```bash
# Other lists you can use (comma-separated, alone or together with level1):
#   https://www.spamhaus.org/drop/drop_v4.json
#   https://www.spamhaus.org/drop/drop_v6.json
#   https://iplists.firehol.org/files/firehol_level2.netset
BLOCKLIST_URLS=https://iplists.firehol.org/files/firehol_level1.netset
```

- **Order of checks:** local networks (`LOCAL_IPS`) are allowed first, then blocklists are checked, then the country rules. A listed address is denied even if its country is allowed.
- **Blocklist-only mode:** if no country rules are configured, every address that is not on a blocklist is allowed, and `GEOIP2_DB` is optional.
- **Sources:** an `http(s)://` URL, or a path to a local file (for example one that another container keeps up to date). Local files are re-read when they change, like the GeoIP database. Prefix an entry with `name=` to choose the name used in logs and metrics, e.g. `drop=https://www.spamhaus.org/drop/drop_v4.json`. Otherwise the last element of the path is used.
- **Refreshing:** URLs are downloaded at startup and then every `BLOCKLIST_REFRESH_INTERVAL` (default `24h`, minimum `1h`) using `ETag`/`If-Modified-Since`, so unchanged lists cost almost nothing. Please follow your provider's terms: Spamhaus asks for [no more than one download per hour to one per day](https://www.spamhaus.org/faq/section/Spamhaus%C2%A0DROP) and blocks clients that fetch too often.
- **Failures:** if a download fails, or returns something that is not a blocklist (an empty file, an HTML error page), the previous copy stays in use and the download is retried with backoff. If the very first download fails the service still starts, with that list empty, unless `BLOCKLIST_REQUIRED=true`.
- **Egress:** this is the only feature in which Geo Guardian makes outbound connections. If you don't want that, point `BLOCKLIST_URLS` at local files instead.
- **Note on FireHOL:** `firehol_level1` also contains bogon and reserved ranges (private ranges, multicast). Addresses in `LOCAL_IPS` are allowed before the blocklists are checked, so your internal clients are not affected.

## ⚙️ Environment Variables

- `GEOIP2_DB` (required unless only `BLOCKLIST_URLS` is configured): Path to GeoIP2 database file (e.g., `/data/GeoLite2-Country.mmdb`)
- `HOST_ADDR` (optional): Server host address to listen on
  - Default: `:80`
- `LOCAL_IPS` (optional): Comma-separated list of local IP ranges in CIDR notation
  - Default: `192.168.0.0/16,10.0.0.0/8,127.0.0.0/8,fd00::/8`
- `TRUSTED_PROXY_COUNT` (optional): Number of trusted proxies (CDN, load balancer) in front of Traefik. The client IP is taken from the `X-Forwarded-For` entry that many positions before the last one; see [Client IP detection](#-client-ip-detection)
  - Default: `0` (Traefik is the edge; the last entry is the client)
- `ACCEPT_COUNTRY_CODES` (optional): Comma-separated list of allowed country codes (ISO 3166-1 alpha-2)
  - Example: `NL,BE,DE,LU`
- `ACCEPT_EUROPEAN_UNION` (optional): When set to a truthy value (`true`, `1`, `yes`), allows any country flagged as part of the EU by GeoIP (`IsInEuropeanUnion`)
- `BLOCK_COUNTRY_CODES` (optional): Comma-separated list of blocked country codes (ISO 3166-1 alpha-2)
  - Example: `CN,RU,US`
  - Cannot be used with `ACCEPT_COUNTRY_CODES` or `ACCEPT_EUROPEAN_UNION` (mutually exclusive)
- `BLOCKLIST_URLS` (optional): Comma-separated list of blocklist URLs or file paths, each optionally prefixed with `name=`; see [IP Blocklists](#-ip-blocklists)
- `BLOCKLIST_REFRESH_INTERVAL` (optional): How often blocklist URLs are downloaded again, as a Go duration (`6h`, `90m`). Values below `1h` are raised to `1h`
  - Default: `24h`
- `BLOCKLIST_REQUIRED` (optional): When truthy, exit at startup if a blocklist cannot be loaded instead of retrying in the background
  - Default: `false`
- `VERBOSE` (optional): Enables verbose logging of allowed and blocked requests
  - Default: `false`

## 🔨 Building

### 🐳 Pre-built Docker Images

Pre-built images are available on Docker Hub:

**[nschermer/geo-guardian](https://hub.docker.com/r/nschermer/geo-guardian)**

```bash
docker pull nschermer/geo-guardian:latest
```

### Native Build

```bash
go build -o geo-guardian
```

### Docker Build

```bash
docker build -f Dockerfile -t geo-guardian:go .
```

## 🚀 Running

### Native

```bash
export GEOIP2_DB=/path/to/GeoLite2-Country.mmdb
export ACCEPT_COUNTRY_CODES=US,CA,GB
export ACCEPT_EUROPEAN_UNION=true
export HOST_ADDR=:8080
./geo-guardian
```

### Docker

```bash
docker run -d \
  -e GEOIP2_DB=/data/GeoLite2-Country.mmdb \
  -e ACCEPT_COUNTRY_CODES=NL,BE,LU \
  -v /path/to/geoip/db:/data \
  geo-guardian:go
```

A sample Docker Compose setup is available at [docker/docker-compose.yml](docker/docker-compose.yml).

## 📊 Benchmark Tool

There is a simple load generator in [benchtool/benchtool.go](benchtool/benchmark.go#L1) that sends 10,000 requests with synthetic `X-Forwarded-For` addresses (10% local-network IPs). Run it against a target server and port to gauge response latency and cache behavior:

```bash
go run ./benchtool/benchtool.go localhost 8080
```

The tool prints mean, median, p99, min, and max latencies for the successful requests.

## 🔌 API

### `GET /`

Checks if the client IP is allowed based on configured rules (local networks, blocklists, country rules).

**Request Headers:**
- `X-Forwarded-For`: Proxy chain set by Traefik (required); see [Client IP detection](#-client-ip-detection)
- `X-Forwarded-Host`: Original requested host (optional, used for host-level metrics/logging)

**Response:**
- `200 OK` with body "OK" - Access allowed
- `403 Forbidden` with body "Forbidden" - Access denied

### 🔎 Client IP detection

`X-Forwarded-For` lists one address per hop, oldest first. Traefik appends the address that connected to it, so the **last** entry is always trustworthy, while entries further left may have been sent by the client (Traefik forwards them when `trustForwardHeader` is enabled on the ForwardAuth middleware). Geo Guardian therefore uses the last entry by default.

If a CDN or load balancer sits in front of Traefik, the last entry is that proxy's address. Set `TRUSTED_PROXY_COUNT` to the number of such hops and Geo Guardian skips that many entries from the right:

```
X-Forwarded-For: <client-supplied?>, <client>, <cdn>
                                      ^ used with TRUSTED_PROXY_COUNT=1
```

Traefik must also trust those proxies at the entrypoint (`forwardedHeaders.trustedIPs`) and the ForwardAuth middleware needs `trustForwardHeader: true`, otherwise Traefik sends only the proxy's address.

### `GET /metrics`

Exposes Prometheus-compatible metrics for monitoring.

**Response:**
- Prometheus text format metrics including:
  - `accepted_internal_total` - Counter of internal network requests accepted
  - `cache_hits_total` - Counter of cache hits
  - `cache_misses_total` - Counter of cache misses
  - `geoip_node_count` - Total number of nodes in GeoIP database
  - `accepted_country_total` - Counter of requests accepted per country (only if non-empty)
  - `blocked_country_total` - Counter of requests blocked per country (only if non-empty)
  - `accepted_host_total` - Counter of requests accepted per host (only if non-empty)
  - `blocked_host_total` - Counter of requests blocked per host (only if non-empty)
  - `blocklist_entries{list}` - Number of entries in each loaded blocklist
  - `blocklist_last_success_timestamp_seconds{list}` - Unix time of the last successful refresh (alert on this going stale)
  - `blocklist_fetch_errors_total{list}` - Counter of failed refreshes
  - `blocked_blocklist_total{list}` - Counter of requests blocked per blocklist

This endpoint can be scraped by **Prometheus**, **Victoria Metrics**, or any Prometheus-compatible monitoring system.

## 📦 Dependencies

- [maxminddb-golang](https://github.com/oschwald/maxminddb-golang) - MaxMind DB reader

