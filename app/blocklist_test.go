package main

import (
	"context"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func mustParseSet(t testing.TB, s string) *ipSet {
	t.Helper()
	set, err := parseBlocklist(strings.NewReader(s), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestParseBlocklistFormats(t *testing.T) {
	cases := []struct {
		name  string
		input string
		in    []string
		out   []string
	}{
		{
			name: "firehol netset",
			input: "# firehol_level1\n#\n\n" +
				"1.2.3.4\n10.1.0.0/16\n192.0.2.0/24\t# trailing comment\n2001:db8::/32\n",
			in:  []string{"1.2.3.4", "10.1.200.9", "192.0.2.255", "2001:db8:ffff::1"},
			out: []string{"1.2.3.5", "10.2.0.0", "192.0.3.0", "2001:db9::1"},
		},
		{
			name: "spamhaus drop.txt",
			input: "; Spamhaus DROP List 2026/12/14\n" +
				"1.10.16.0/20 ; SBL256894\n2.26.75.0/24 ; SBL698389\n; EOF\n",
			in:  []string{"1.10.16.0", "1.10.31.255", "2.26.75.7"},
			out: []string{"1.10.32.0", "2.26.76.0"},
		},
		{
			name: "spamhaus drop json",
			input: `{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}` + "\n" +
				`{"cidr":"2a14:c380:12::/48","sblid":"SBL688015","rir":"ripencc"}` + "\n" +
				`{"type":"metadata","timestamp":1797258404,"size":107118,"records":2}` + "\n",
			in:  []string{"1.10.20.1", "2a14:c380:12::5"},
			out: []string{"1.10.32.1", "2a14:c380:13::1"},
		},
		{
			name:  "crlf and unmasked prefix",
			input: "192.0.2.77/24\r\n198.51.100.1\r\n",
			in:    []string{"192.0.2.1", "198.51.100.1"},
			out:   []string{"198.51.100.2"},
		},
		{
			name:  "ipv4-mapped entry and lookup",
			input: "::ffff:203.0.113.5\n",
			in:    []string{"203.0.113.5", "::ffff:203.0.113.5"},
			out:   []string{"203.0.113.6"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			set := mustParseSet(t, c.input)
			for _, s := range c.in {
				if !set.contains(netip.MustParseAddr(s)) {
					t.Errorf("%s should be in the set", s)
				}
			}
			for _, s := range c.out {
				if set.contains(netip.MustParseAddr(s)) {
					t.Errorf("%s should not be in the set", s)
				}
			}
		})
	}
}

func TestParseBlocklistRejects(t *testing.T) {
	cases := map[string]string{
		"empty":         "",
		"only comments": "# nothing\n; here\n",
		"html page":     "<html>\n<head><title>502 Bad Gateway</title></head>\n<body>\n<h1>Bad Gateway</h1>\n</body>\n</html>\n",
		"too large":     strings.Repeat("192.0.2.1\n", 200),
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parseBlocklist(strings.NewReader(input), 1000); err == nil {
				t.Error("expected an error")
			}
		})
	}

	// A few bad lines among many good ones are tolerated.
	logger.SetOutput(io.Discard)
	set, err := parseBlocklist(strings.NewReader("192.0.2.1\n198.51.100.1\nnot an ip\n"), 1000)
	if err != nil || set.entries != 2 {
		t.Errorf("got entries=%v err=%v, want 2 entries and no error", set, err)
	}
}

func TestIPSetMergeAndBounds(t *testing.T) {
	set := mustParseSet(t, strings.Join([]string{
		"10.0.0.0/24",
		"10.0.1.0/24",   // adjacent: merges with the first
		"10.0.0.128/25", // contained
		"10.0.5.0/24",
		"255.255.255.255",
		"0.0.0.0",
	}, "\n"))
	if got := len(set.ranges); got != 4 {
		t.Errorf("got %d ranges, want 4", got)
	}
	if set.entries != 6 {
		t.Errorf("got %d entries, want 6", set.entries)
	}
	for ip, want := range map[string]bool{
		"9.255.255.255":   false,
		"10.0.0.0":        true,
		"10.0.1.255":      true,
		"10.0.2.0":        false,
		"10.0.5.255":      true,
		"10.0.6.0":        false,
		"0.0.0.0":         true,
		"0.0.0.1":         false,
		"255.255.255.255": true,
		"255.255.255.254": false,
	} {
		if got := set.contains(netip.MustParseAddr(ip)); got != want {
			t.Errorf("contains(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestIPSetFamilies(t *testing.T) {
	// 0.0.0.0/0 must not cover IPv6, and ::/0 covers everything.
	v4 := mustParseSet(t, "0.0.0.0/0\n")
	if !v4.contains(netip.MustParseAddr("8.8.8.8")) || v4.contains(netip.MustParseAddr("2001:db8::1")) {
		t.Error("0.0.0.0/0 should match only IPv4")
	}
	all := mustParseSet(t, "::/0\n")
	if !all.contains(netip.MustParseAddr("8.8.8.8")) || !all.contains(netip.MustParseAddr("2001:db8::1")) {
		t.Error("::/0 should match everything")
	}
	// A zone must not change the result.
	set := mustParseSet(t, "fe80::/10\n")
	if !set.contains(netip.MustParseAddr("fe80::1%eth0")) {
		t.Error("zoned address should match")
	}
	// An empty snapshot matches nothing.
	if (&Blocklist{}).Contains(netip.MustParseAddr("1.2.3.4")) {
		t.Error("unloaded list must not match")
	}
}

func TestBlocklistRefreshHTTP(t *testing.T) {
	logger.SetOutput(io.Discard)
	var (
		body        atomic.Value
		status      atomic.Int32
		conditional atomic.Int32
	)
	body.Store("192.0.2.0/24\n")
	status.Store(http.StatusOK)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "" {
			t.Error("missing User-Agent")
		}
		if code := int(status.Load()); code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		if r.Header.Get("If-None-Match") == `"v1"` {
			conditional.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		io.WriteString(w, body.Load().(string))
	}))
	defer srv.Close()

	b := newBlocklist("", srv.URL+"/list.netset?token=secret")
	if b.name != "list.netset" {
		t.Errorf("name = %q", b.name)
	}
	if strings.Contains(b.describe(), "secret") {
		t.Errorf("describe leaks the query string: %s", b.describe())
	}
	ctx := context.Background()
	in, out := netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("198.51.100.1")

	if err := b.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if !b.Contains(in) || b.Contains(out) || b.lastSuccess.Load() == 0 {
		t.Fatal("list not loaded")
	}

	// 304 keeps the snapshot and counts as a success.
	if err := b.Refresh(ctx); err != nil || conditional.Load() != 1 {
		t.Fatalf("conditional refresh: err=%v conditional=%d", err, conditional.Load())
	}

	// Errors keep the previous snapshot.
	status.Store(http.StatusServiceUnavailable)
	if err := b.Refresh(ctx); err == nil {
		t.Fatal("expected an error for a 503")
	}
	if !b.Contains(in) || b.fetchErrors.Load() != 1 {
		t.Error("snapshot should survive a failed refresh")
	}

	// So does a garbage body.
	status.Store(http.StatusOK)
	b.etag = ""
	body.Store("<html>oops</html>\n")
	if err := b.Refresh(ctx); err == nil || !b.Contains(in) {
		t.Errorf("garbage body: err=%v, snapshot kept=%v", err, b.Contains(in))
	}

	// A good new body replaces the snapshot.
	body.Store("198.51.100.0/24\n")
	if err := b.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if b.Contains(in) || !b.Contains(out) {
		t.Error("snapshot not replaced")
	}
}

func TestBlocklistRefreshFile(t *testing.T) {
	logger.SetOutput(io.Discard)
	file := filepath.Join(t.TempDir(), "list.txt")
	write := func(content string, mod time.Time) {
		t.Helper()
		if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(file, mod, mod); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	write("192.0.2.1\n", now)

	b := newBlocklist("", file)
	if b.name != "list.txt" || b.isURL {
		t.Fatalf("name=%q isURL=%v", b.name, b.isURL)
	}
	ctx := context.Background()
	if err := b.Refresh(ctx); err != nil || !b.Contains(netip.MustParseAddr("192.0.2.1")) {
		t.Fatalf("initial load: %v", err)
	}

	// Unchanged mtime: not re-read, even though the content differs.
	first := b.set.Load()
	if err := b.Refresh(ctx); err != nil || b.set.Load() != first {
		t.Fatal("unchanged file should not be reloaded")
	}

	write("192.0.2.2\n", now.Add(time.Minute))
	if err := b.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if b.Contains(netip.MustParseAddr("192.0.2.1")) || !b.Contains(netip.MustParseAddr("192.0.2.2")) {
		t.Error("file change not picked up")
	}

	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := b.Refresh(ctx); err == nil || !b.Contains(netip.MustParseAddr("192.0.2.2")) {
		t.Error("a missing file should error and keep the snapshot")
	}
}

func TestParseBlocklistSources(t *testing.T) {
	lists, err := parseBlocklistSources(
		" https://www.spamhaus.org/drop/drop_v4.json, fh=https://example.com/a/level1.netset?x=1=2 ," +
			"/data/list.txt,C:\\data\\list.txt,/other/list.txt,,")
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		name, source string
		isURL        bool
	}{
		{"drop_v4.json", "https://www.spamhaus.org/drop/drop_v4.json", true},
		{"fh", "https://example.com/a/level1.netset?x=1=2", true},
		{"list.txt", "/data/list.txt", false},
		{"list.txt-2", `C:\data\list.txt`, false},
		{"list.txt-3", "/other/list.txt", false},
	}
	if len(lists) != len(want) {
		t.Fatalf("got %d lists, want %d", len(lists), len(want))
	}
	for i, w := range want {
		if l := lists[i]; l.name != w.name || l.source != w.source || l.isURL != w.isURL {
			t.Errorf("list %d = {%q %q %v}, want %+v", i, l.name, l.source, l.isURL, w)
		}
	}

	for _, bad := range []string{"name=", "https://"} {
		if _, err := parseBlocklistSources(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
	if lists, err := parseBlocklistSources(""); err != nil || len(lists) != 0 {
		t.Errorf("empty input: %v %v", lists, err)
	}
}

func TestParseBlocklistInterval(t *testing.T) {
	logger.SetOutput(io.Discard)
	for in, want := range map[string]time.Duration{
		"":    defaultBlocklistInterval,
		"6h":  6 * time.Hour,
		"10m": time.Hour,
	} {
		if got, err := parseBlocklistInterval(in); err != nil || got != want {
			t.Errorf("%q: got %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"soon", "-1h", "0"} {
		if _, err := parseBlocklistInterval(in); err == nil {
			t.Errorf("%q should be rejected", in)
		}
	}
}

// setBlocklistsForTest installs lists and resets the rule globals, restoring
// them when the test ends.
func setBlocklistsForTest(t *testing.T, lists ...string) {
	t.Helper()
	logger.SetOutput(io.Discard)
	oldLists, oldLocal, oldCodes, oldBlock, oldEU := blocklists, localIPNetworks, countryCodes, blockCountryCodes, acceptEuropeanUnion
	t.Cleanup(func() {
		blocklists, localIPNetworks, countryCodes, blockCountryCodes, acceptEuropeanUnion = oldLists, oldLocal, oldCodes, oldBlock, oldEU
	})
	blocklists = nil
	for i, content := range lists {
		b := &Blocklist{name: "list" + string(rune('a'+i))}
		b.set.Store(mustParseSet(t, content))
		blocklists = append(blocklists, b)
	}
}

func statusFor(t *testing.T, srv *httptest.Server, xff string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	req.Header.Set("X-Forwarded-For", xff)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestIndexHandlerBlocklistOnly(t *testing.T) {
	setBlocklistsForTest(t, "203.0.113.0/24\n", "2001:db8::/32\n10.9.0.0/16\n")
	localIPNetworks = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	countryCodes, blockCountryCodes, acceptEuropeanUnion = map[string]bool{}, map[string]bool{}, false
	oldDB := geoipDB
	t.Cleanup(func() { geoipDB = oldDB })
	geoipDB = nil // blocklist-only mode needs no GeoIP database

	srv := httptest.NewServer(http.HandlerFunc(indexHandler))
	defer srv.Close()

	for _, c := range []struct {
		xff  string
		want int
	}{
		{"8.8.8.8", http.StatusOK},
		{"203.0.113.77", http.StatusForbidden},
		{"2001:db8::1", http.StatusForbidden},
		{"2001:db9::1", http.StatusOK},
		{"::ffff:203.0.113.77", http.StatusForbidden},
		// Local networks are allowed before the blocklists are consulted.
		{"10.9.1.1", http.StatusOK},
		// A client-supplied listed address on the left must not matter.
		{"203.0.113.77, 8.8.8.8", http.StatusOK},
		{"8.8.8.8, 203.0.113.77", http.StatusForbidden},
	} {
		if got := statusFor(t, srv, c.xff); got != c.want {
			t.Errorf("X-Forwarded-For %q: got %d, want %d", c.xff, got, c.want)
		}
	}
	if got := blocklists[0].blocked.Load(); got != 3 {
		t.Errorf("blocked counter for first list = %d, want 3", got)
	}
}

func TestIndexHandlerBlocklistBeatsAllowedCountry(t *testing.T) {
	srv := setupHandlerTest(t) // allows NL
	nl := "145.53.0.1"
	if got := statusFor(t, srv, nl); got != http.StatusOK {
		t.Fatalf("baseline: got %d, want 200", got)
	}
	setBlocklistsForTest(t, "145.53.0.0/16\n")
	localIPNetworks = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	countryCodes = map[string]bool{"NL": true}
	blockCountryCodes = map[string]bool{}
	if got := statusFor(t, srv, nl); got != http.StatusForbidden {
		t.Errorf("listed address in an allowed country: got %d, want 403", got)
	}
}

func TestWriteBlocklistMetrics(t *testing.T) {
	setBlocklistsForTest(t, "192.0.2.0/24\n")
	blocklists[0].blocked.Add(2)
	rec := httptest.NewRecorder()
	metricsHandler(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`blocklist_entries{list="lista"} 1`,
		`blocked_blocklist_total{list="lista"} 2`,
		`blocklist_fetch_errors_total{list="lista"} 0`,
		`blocklist_last_success_timestamp_seconds{list="lista"} 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}

func BenchmarkBlocklistContains(b *testing.B) {
	rng := rand.New(rand.NewPCG(1, 2))
	var sb strings.Builder
	for range 20_000 {
		a := netip.AddrFrom4([4]byte{byte(rng.UintN(224)), byte(rng.UintN(256)), byte(rng.UintN(256)), 0})
		sb.WriteString(netip.PrefixFrom(a, 16+int(rng.UintN(9))).String() + "\n")
	}
	set := mustParseSet(b, sb.String())
	ips := make([]netip.Addr, 1024)
	for i := range ips {
		ips[i] = netip.AddrFrom4([4]byte{byte(rng.UintN(224)), byte(rng.UintN(256)), byte(rng.UintN(256)), byte(rng.UintN(256))})
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		set.contains(ips[i&1023])
	}
}

// The IPv4 fast path must agree with the generic search over all ranges.
func TestIPSetV4PathMatchesGeneric(t *testing.T) {
	logger.SetOutput(io.Discard)
	rng := rand.New(rand.NewPCG(11, 12))
	for round := range 20 {
		var sb strings.Builder
		for range 1 + rng.IntN(300) {
			a := netip.AddrFrom4([4]byte{byte(rng.UintN(8)), byte(rng.UintN(256)), byte(rng.UintN(256)), byte(rng.UintN(256))})
			sb.WriteString(netip.PrefixFrom(a, 8+rng.IntN(25)).String() + "\n")
		}
		if round%5 == 0 {
			sb.WriteString("2001:db8::/32\n::ffff:0:0/96\n") // v6 entries, and the whole mapped block
		}
		set := mustParseSet(t, sb.String())
		for range 5000 {
			a := netip.AddrFrom4([4]byte{byte(rng.UintN(10)), byte(rng.UintN(256)), byte(rng.UintN(256)), byte(rng.UintN(256))})
			if got, want := set.contains(a), set.contains6(u128FromAddr(a)); got != want {
				t.Fatalf("round %d, %s: fast path %v, generic %v", round, a, got, want)
			}
		}
	}
}
