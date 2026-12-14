package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

const (
	defaultBlocklistInterval = 24 * time.Hour
	minBlocklistInterval     = time.Hour
	// fileBlocklistInterval is how often local files are checked for changes;
	// a stat is cheap, so it doesn't follow BLOCKLIST_REFRESH_INTERVAL.
	fileBlocklistInterval = 15 * time.Minute
	blocklistRetryMin     = 5 * time.Minute
	blocklistRetryMax     = time.Hour
	blocklistHTTPTimeout  = 30 * time.Second
	maxBlocklistBytes     = 32 << 20
)

// u128 is an address in the IPv6 address space. IPv4 addresses live in the
// IPv4-mapped block ::ffff:0:0/96, so a single sorted list covers both
// families and a v4 address can never match a v6 prefix by accident.
type u128 struct{ hi, lo uint64 }

func (a u128) compare(b u128) int {
	switch {
	case a.hi != b.hi:
		if a.hi < b.hi {
			return -1
		}
		return 1
	case a.lo != b.lo:
		if a.lo < b.lo {
			return -1
		}
		return 1
	}
	return 0
}

// inc returns a+1. The caller must make sure a is not the maximum value.
func (a u128) inc() u128 {
	a.lo++
	if a.lo == 0 {
		a.hi++
	}
	return a
}

func u128FromAddr(a netip.Addr) u128 {
	b := a.Unmap().As16()
	return u128{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

// hostMask returns a value with the n lowest bits set.
func hostMask(n int) u128 {
	if n >= 64 {
		return u128{(uint64(1) << (n - 64)) - 1, ^uint64(0)}
	}
	return u128{0, (uint64(1) << n) - 1}
}

// ipRange is an inclusive range of addresses.
type ipRange struct{ lo, hi u128 }

func prefixRange(p netip.Prefix) ipRange {
	bits := p.Bits()
	if p.Addr().Is4() {
		bits += 96
	}
	base := u128FromAddr(p.Addr())
	mask := hostMask(128 - bits)
	lo := u128{base.hi &^ mask.hi, base.lo &^ mask.lo}
	return ipRange{lo, u128{lo.hi | mask.hi, lo.lo | mask.lo}}
}

// ipSet is an immutable set of address ranges, sorted and non-overlapping.
type ipSet struct {
	ranges  []ipRange // everything, in u128 space
	entries int       // entries in the source, before overlapping ones were merged

	// IPv4 is most of the traffic, so it gets its own compact copy of the
	// ranges: 4-byte keys keep the binary search inside the CPU cache.
	v4lo, v4hi []uint32
}

var (
	mappedLo = u128{0, 0xffff_0000_0000} // ::ffff:0.0.0.0
	mappedHi = u128{0, 0xffff_ffff_ffff} // ::ffff:255.255.255.255
)

// newIPSet sorts and merges overlapping or adjacent ranges. It reuses the
// slice it is given.
func newIPSet(ranges []ipRange, entries int) *ipSet {
	slices.SortFunc(ranges, func(a, b ipRange) int { return a.lo.compare(b.lo) })
	merged := ranges[:0]
	for _, r := range ranges {
		if n := len(merged); n > 0 {
			last := &merged[n-1]
			// inc is only evaluated when last.hi < r.lo, so it can't overflow.
			if r.lo.compare(last.hi) <= 0 || r.lo == last.hi.inc() {
				if r.hi.compare(last.hi) > 0 {
					last.hi = r.hi
				}
				continue
			}
		}
		merged = append(merged, r)
	}
	s := &ipSet{ranges: slices.Clip(merged), entries: entries}

	// Clip every range to the IPv4-mapped block. An IPv6 range such as ::/0
	// that spans the block counts as covering the part of it inside.
	for _, r := range s.ranges {
		if r.hi.compare(mappedLo) < 0 || r.lo.compare(mappedHi) > 0 {
			continue
		}
		lo, hi := r.lo, r.hi
		if lo.compare(mappedLo) < 0 {
			lo = mappedLo
		}
		if hi.compare(mappedHi) > 0 {
			hi = mappedHi
		}
		s.v4lo = append(s.v4lo, uint32(lo.lo))
		s.v4hi = append(s.v4hi, uint32(hi.lo))
	}
	s.v4lo, s.v4hi = slices.Clip(s.v4lo), slices.Clip(s.v4hi)
	return s
}

// contains is a binary search that neither allocates nor locks.
func (s *ipSet) contains(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.Is4() {
		b := ip.As4()
		return s.contains4(binary.BigEndian.Uint32(b[:]))
	}
	return s.contains6(u128FromAddr(ip))
}

func (s *ipSet) contains4(x uint32) bool {
	lo := s.v4lo
	if len(lo) == 0 || lo[0] > x {
		return false
	}
	// Branch-free search for the last range starting at or below x.
	base, n := 0, len(lo)
	for n > 1 {
		half := n >> 1
		if lo[base+half] <= x {
			base += half
		}
		n -= half
	}
	return x <= s.v4hi[base]
}

func (s *ipSet) contains6(x u128) bool {
	lo, hi := 0, len(s.ranges)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if s.ranges[mid].lo.compare(x) <= 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo > 0 && x.compare(s.ranges[lo-1].hi) <= 0
}

// parseBlocklist reads a blocklist and returns the addresses in it. Supported
// line formats, which can be mixed:
//
//	192.0.2.1                          a single address
//	192.0.2.0/24                       a prefix (FireHOL .netset/.ipset)
//	192.0.2.0/24 ; SBL123456           with a trailing comment (Spamhaus drop.txt)
//	{"cidr":"192.0.2.0/24",...}        JSON lines (Spamhaus drop_v4.json)
//
// Lines starting with # or ; and blank lines are skipped. The input is
// rejected if it is larger than maxBytes, has no valid entries, or has more
// invalid lines than valid ones (usually an HTML error page).
func parseBlocklist(r io.Reader, maxBytes int64) (*ipSet, error) {
	limited := &io.LimitedReader{R: r, N: maxBytes + 1}
	scanner := bufio.NewScanner(limited)

	var ranges []ipRange
	var bad int
	var firstBad string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}

		var rng ipRange
		var ok bool
		if line[0] == '{' {
			var skip bool
			rng, ok, skip = parseJSONEntry(line)
			if skip {
				continue
			}
		} else {
			rng, ok = parseEntry(line)
		}
		if !ok {
			if bad == 0 {
				firstBad = line
			}
			bad++
			continue
		}
		ranges = append(ranges, rng)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if limited.N <= 0 {
		return nil, fmt.Errorf("larger than %d bytes", maxBytes)
	}
	if len(ranges) == 0 {
		return nil, errors.New("no valid entries")
	}
	if bad > len(ranges) {
		return nil, fmt.Errorf("%d of %d lines are not valid entries, first: %.60q", bad, bad+len(ranges), firstBad)
	}
	if bad > 0 {
		logger.Printf("Warning: skipped %d invalid blocklist line(s), first: %.60q\n", bad, firstBad)
	}
	return newIPSet(ranges, len(ranges)), nil
}

// parseEntry parses "addr" or "prefix", optionally followed by a comment.
func parseEntry(line string) (ipRange, bool) {
	if i := strings.IndexAny(line, "#;"); i >= 0 {
		line = line[:i]
	}
	if i := strings.IndexAny(line, " \t"); i >= 0 {
		line = line[:i]
	}
	return parseAddrOrPrefix(line)
}

func parseAddrOrPrefix(s string) (ipRange, bool) {
	if strings.IndexByte(s, '/') >= 0 {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return ipRange{}, false
		}
		return prefixRange(p), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return ipRange{}, false
	}
	x := u128FromAddr(a)
	return ipRange{x, x}, true
}

// parseJSONEntry returns skip for the trailing metadata record.
func parseJSONEntry(line string) (rng ipRange, ok, skip bool) {
	var rec struct {
		CIDR string `json:"cidr"`
		Type string `json:"type"`
	}
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		return ipRange{}, false, false
	}
	if rec.Type == "metadata" {
		return ipRange{}, false, true
	}
	rng, ok = parseAddrOrPrefix(rec.CIDR)
	return rng, ok, false
}

// Blocklist is a remote or local list of addresses to deny. The current
// contents are an immutable snapshot, so lookups never block and a failed
// refresh leaves the previous snapshot in place.
type Blocklist struct {
	name   string
	source string // URL or file path
	isURL  bool

	set atomic.Pointer[ipSet]

	lastSuccess atomic.Int64 // unix seconds
	fetchErrors atomic.Int64
	blocked     atomic.Int64

	// Only touched by Refresh, which runs on one goroutine at a time.
	etag         string
	lastModified string
	modTime      time.Time
}

var blocklistHTTPClient = &http.Client{
	Timeout: blocklistHTTPTimeout,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("stopped after 5 redirects")
		}
		if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
			return errors.New("refusing redirect from https to http")
		}
		return nil
	},
}

func newBlocklist(name, source string) *Blocklist {
	isURL := strings.HasPrefix(source, "http://") || strings.HasPrefix(source, "https://")
	if name == "" {
		name = defaultBlocklistName(source, isURL)
	}
	return &Blocklist{name: name, source: source, isURL: isURL}
}

func defaultBlocklistName(source string, isURL bool) string {
	if isURL {
		if u, err := url.Parse(source); err == nil {
			if base := path.Base(u.Path); base != "." && base != "/" {
				return base
			}
			return u.Hostname()
		}
	}
	return filepath.Base(source)
}

// describe returns the source with credentials and query string removed.
func (b *Blocklist) describe() string {
	if !b.isURL {
		return b.source
	}
	u, err := url.Parse(b.source)
	if err != nil {
		return "(invalid URL)"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// Contains reports whether ip is on the list. It is false until the first
// successful load.
func (b *Blocklist) Contains(ip netip.Addr) bool {
	s := b.set.Load()
	return s != nil && s.contains(ip)
}

// Entries returns the number of entries in the current snapshot.
func (b *Blocklist) Entries() int {
	if s := b.set.Load(); s != nil {
		return s.entries
	}
	return 0
}

// Refresh loads the list if it changed. On error the previous snapshot stays.
func (b *Blocklist) Refresh(ctx context.Context) error {
	var err error
	if b.isURL {
		err = b.refreshHTTP(ctx)
	} else {
		err = b.refreshFile()
	}
	if err != nil {
		b.fetchErrors.Add(1)
		return err
	}
	b.lastSuccess.Store(time.Now().Unix())
	return nil
}

func (b *Blocklist) store(set *ipSet) {
	b.set.Store(set)
	logger.Printf("Blocklist %s loaded: %d entries, %d ranges\n", b.name, set.entries, len(set.ranges))
}

func (b *Blocklist) refreshFile() error {
	info, err := os.Stat(b.source)
	if err != nil {
		return err
	}
	if b.set.Load() != nil && info.ModTime().Equal(b.modTime) {
		return nil
	}
	f, err := os.Open(b.source)
	if err != nil {
		return err
	}
	defer f.Close()

	set, err := parseBlocklist(f, maxBlocklistBytes)
	if err != nil {
		return err
	}
	b.modTime = info.ModTime()
	b.store(set)
	return nil
}

func (b *Blocklist) refreshHTTP(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.source, nil)
	if err != nil {
		return errors.New("invalid URL")
	}
	req.Header.Set("User-Agent", "geo-guardian/"+version)
	// Only ask for a 304 when there is a snapshot to keep.
	if b.set.Load() != nil {
		if b.etag != "" {
			req.Header.Set("If-None-Match", b.etag)
		}
		if b.lastModified != "" {
			req.Header.Set("If-Modified-Since", b.lastModified)
		}
	}

	resp, err := blocklistHTTPClient.Do(req)
	if err != nil {
		// url.Error repeats the full URL, which can contain credentials.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNotModified:
		return nil
	case http.StatusOK:
	default:
		return fmt.Errorf("unexpected status %s", resp.Status)
	}

	set, err := parseBlocklist(resp.Body, maxBlocklistBytes)
	if err != nil {
		return err
	}
	b.etag = resp.Header.Get("ETag")
	b.lastModified = resp.Header.Get("Last-Modified")
	b.store(set)
	return nil
}

// run keeps the list fresh until ctx is cancelled. Errors are retried with
// exponential backoff, capped at the refresh interval and at an hour, so a
// provider that is down or rate limiting us isn't hammered.
func (b *Blocklist) run(ctx context.Context, interval time.Duration) {
	if !b.isURL {
		interval = min(interval, fileBlocklistInterval)
	}
	retry := blocklistRetryMin
	wait := interval
	if b.set.Load() == nil { // the initial load failed
		wait = min(retry, interval)
		retry *= 2
	}
	for {
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if err := b.Refresh(ctx); err != nil {
			logger.Printf("Error refreshing blocklist %s: %v\n", b.name, sanitizeLog(err.Error()))
			wait = min(retry, interval, blocklistRetryMax)
			retry = min(retry*2, blocklistRetryMax)
			continue
		}
		wait = interval
		retry = blocklistRetryMin
	}
}

var blocklistNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// parseBlocklistSources parses BLOCKLIST_URLS: comma-separated http(s) URLs
// or file paths, each optionally prefixed with "name=". The name labels the
// list in logs and metrics and defaults to the last path element.
func parseBlocklistSources(s string) ([]*Blocklist, error) {
	var lists []*Blocklist
	names := make(map[string]int)
	for _, spec := range strings.Split(s, ",") {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		name, source := "", spec
		if i := strings.IndexByte(spec, '='); i > 0 && blocklistNameRe.MatchString(spec[:i]) {
			name, source = spec[:i], strings.TrimSpace(spec[i+1:])
		}
		if source == "" {
			return nil, fmt.Errorf("blocklist %q has no URL or path", name)
		}
		b := newBlocklist(name, source)
		if b.isURL {
			if u, err := url.Parse(source); err != nil || u.Host == "" {
				return nil, fmt.Errorf("invalid blocklist URL %q", (&Blocklist{source: source, isURL: true}).describe())
			}
		}
		// Keep metric labels unique.
		names[b.name]++
		if n := names[b.name]; n > 1 {
			b.name = fmt.Sprintf("%s-%d", b.name, n)
		}
		lists = append(lists, b)
	}
	return lists, nil
}

// parseBlocklistInterval parses BLOCKLIST_REFRESH_INTERVAL, a Go duration.
// Values below an hour are raised to an hour to stay within the limits
// providers such as Spamhaus ask for.
func parseBlocklistInterval(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return defaultBlocklistInterval, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("BLOCKLIST_REFRESH_INTERVAL must be a positive duration such as 6h, got %q", s)
	}
	if d < minBlocklistInterval {
		logger.Printf("Warning: BLOCKLIST_REFRESH_INTERVAL %s is below the minimum, using %s\n", s, minBlocklistInterval)
		return minBlocklistInterval, nil
	}
	return d, nil
}

// matchBlocklist returns the first list that contains ip, or nil.
func matchBlocklist(ip netip.Addr) *Blocklist {
	for _, b := range blocklists {
		if b.Contains(ip) {
			return b
		}
	}
	return nil
}
