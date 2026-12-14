package main

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// overflowKey collects counts for new keys once a boundedSyncMap is full,
// so totals stay correct and the overflow is visible in /metrics.
const overflowKey = "__overflow__"

// boundedSyncMap is a sync.Map that stops accepting new keys once max is
// reached; counts for further new keys go to overflowKey instead.
type boundedSyncMap struct {
	m   sync.Map
	n   atomic.Int64
	max int64
}

func (b *boundedSyncMap) increment(key string) {
	// Fast path: key already exists.
	if v, ok := b.m.Load(key); ok {
		v.(*atomic.Int64).Add(1)
		return
	}
	// Slow path: new key. Once the cap is reached, count it under overflowKey
	// (which does not count toward the cap).
	counted := true
	if b.n.Load() >= b.max {
		key = overflowKey
		counted = false
	}
	v, loaded := b.m.LoadOrStore(key, &atomic.Int64{})
	v.(*atomic.Int64).Add(1)
	if !loaded && counted {
		b.n.Add(1)
	}
}

func (b *boundedSyncMap) rangeEntries(fn func(key string, val int64) bool) {
	b.m.Range(func(k, v any) bool {
		return fn(k.(string), v.(*atomic.Int64).Load())
	})
}

// Metrics tracks request statistics
type Metrics struct {
	internalAccepted  atomic.Int64
	cacheHits         atomic.Int64
	cacheMisses       atomic.Int64
	blockedPerCountry boundedSyncMap // capped at 500 (≈250 real country codes)
	allowedPerCountry boundedSyncMap
	blockedPerHost    boundedSyncMap // capped at 10 000
	allowedPerHost    boundedSyncMap
	mu                sync.RWMutex // only guards geoipNodeCount and geoipBuildEpoch
	geoipNodeCount    uint
	geoipBuildEpoch   time.Time
}

func newMetrics() *Metrics {
	m := &Metrics{}
	m.blockedPerCountry.max = 500
	m.allowedPerCountry.max = 500
	m.blockedPerHost.max = 10_000
	m.allowedPerHost.max = 10_000
	return m
}

func (m *Metrics) RecordInternalRequest() {
	m.internalAccepted.Add(1)
}

func (m *Metrics) RecordAllowedRequest(country, host string) {
	if country != "" {
		m.allowedPerCountry.increment(country)
	}
	if host != "" {
		m.allowedPerHost.increment(host)
	}
}

func (m *Metrics) RecordBlockedRequest(country, host string) {
	if country != "" {
		m.blockedPerCountry.increment(country)
	}
	if host != "" {
		m.blockedPerHost.increment(host)
	}
}

func (m *Metrics) RecordAllowedHost(host string) {
	if host != "" {
		m.allowedPerHost.increment(host)
	}
}

func (m *Metrics) RecordCacheHit() {
	m.cacheHits.Add(1)
}

func (m *Metrics) RecordCacheMiss() {
	m.cacheMisses.Add(1)
}

func (m *Metrics) SetGeoIPInfo(nodeCount uint, buildEpoch time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.geoipNodeCount = nodeCount
	m.geoipBuildEpoch = buildEpoch
}

func (m *Metrics) GetStats() (internal int64, cacheHits int64, cacheMisses int64, geoipNodeCount uint, geoipBuildEpoch time.Time) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.internalAccepted.Load(), m.cacheHits.Load(), m.cacheMisses.Load(), m.geoipNodeCount, m.geoipBuildEpoch
}

// labelValueEscaper escapes label values per the Prometheus text format.
var labelValueEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func writeSyncMapMetrics(buf *bytes.Buffer, sm *boundedSyncMap, help, metricType, metricName, labelKey string) {
	first := true
	sm.rangeEntries(func(k string, val int64) bool {
		if first {
			fmt.Fprintf(buf, "# HELP %s %s\n# TYPE %s %s\n", metricName, help, metricName, metricType)
			first = false
		}
		fmt.Fprintf(buf, "%s{%s=\"%s\"} %d\n", metricName, labelKey, labelValueEscaper.Replace(k), val)
		return true
	})
	if !first {
		buf.WriteByte('\n')
	}
}

// writeBlocklistMetrics writes one series per configured list. The list name
// comes from the configuration, so the label cardinality is bounded.
func writeBlocklistMetrics(buf *bytes.Buffer, lists []*Blocklist) {
	if len(lists) == 0 {
		return
	}
	series := []struct {
		name, help, typ string
		value           func(*Blocklist) int64
	}{
		{"blocklist_entries", "Number of entries in the loaded blocklist", "gauge",
			func(b *Blocklist) int64 { return int64(b.Entries()) }},
		{"blocklist_last_success_timestamp_seconds", "Unix time of the last successful blocklist refresh, 0 if never", "gauge",
			func(b *Blocklist) int64 { return b.lastSuccess.Load() }},
		{"blocklist_fetch_errors_total", "Counter of failed blocklist refreshes", "counter",
			func(b *Blocklist) int64 { return b.fetchErrors.Load() }},
		{"blocked_blocklist_total", "Counter of requests blocked per blocklist", "counter",
			func(b *Blocklist) int64 { return b.blocked.Load() }},
	}
	for _, s := range series {
		fmt.Fprintf(buf, "# HELP %s %s\n# TYPE %s %s\n", s.name, s.help, s.name, s.typ)
		for _, b := range lists {
			fmt.Fprintf(buf, "%s{list=\"%s\"} %d\n", s.name, labelValueEscaper.Replace(b.name), s.value(b))
		}
		buf.WriteByte('\n')
	}
}

func metricsHandler(w http.ResponseWriter, r *http.Request) {
	internal, cacheHits, cacheMisses, geoipNodeCount, geoipBuildEpoch := metrics.GetStats()

	var buf bytes.Buffer

	// Write Prometheus metrics in text format
	fmt.Fprintf(&buf, "# HELP accepted_internal_total Counter of internal network requests accepted\n")
	fmt.Fprintf(&buf, "# TYPE accepted_internal_total counter\n")
	fmt.Fprintf(&buf, "accepted_internal_total %d\n\n", internal)

	fmt.Fprintf(&buf, "# HELP cache_hits_total Counter of cache hits\n")
	fmt.Fprintf(&buf, "# TYPE cache_hits_total counter\n")
	fmt.Fprintf(&buf, "cache_hits_total %d\n\n", cacheHits)

	fmt.Fprintf(&buf, "# HELP cache_misses_total Counter of cache misses\n")
	fmt.Fprintf(&buf, "# TYPE cache_misses_total counter\n")
	fmt.Fprintf(&buf, "cache_misses_total %d\n\n", cacheMisses)

	fmt.Fprintf(&buf, "# HELP geoip_node_count Total number of nodes in GeoIP database\n")
	fmt.Fprintf(&buf, "# TYPE geoip_node_count gauge\n")
	fmt.Fprintf(&buf, "geoip_node_count %d\n\n", geoipNodeCount)

	fmt.Fprintf(&buf, "# HELP geoip_build_timestamp GeoIP database build timestamp in milliseconds\n")
	fmt.Fprintf(&buf, "# TYPE geoip_build_timestamp gauge\n")
	fmt.Fprintf(&buf, "geoip_build_timestamp{date=\"%s\"} %d\n\n", geoipBuildEpoch.Format(time.RFC3339), geoipBuildEpoch.UnixMilli())

	writeSyncMapMetrics(&buf, &metrics.allowedPerCountry, "Counter of requests accepted per country", "counter", "accepted_country_total", "country")
	writeSyncMapMetrics(&buf, &metrics.blockedPerCountry, "Counter of requests blocked per country", "counter", "blocked_country_total", "country")
	writeSyncMapMetrics(&buf, &metrics.allowedPerHost, "Counter of requests accepted per host", "counter", "accepted_host_total", "host")
	writeSyncMapMetrics(&buf, &metrics.blockedPerHost, "Counter of requests blocked per host", "counter", "blocked_host_total", "host")

	writeBlocklistMetrics(&buf, blocklists)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Write(buf.Bytes())
}
