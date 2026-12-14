package main

import (
	"bytes"
	"io"
	"math/rand/v2"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
)

// Real lists make the benchmarks meaningful. Point BLOCKLIST_BENCH_FILES at
// comma-separated list files, e.g. a downloaded firehol_level1.netset and
// drop_v4.json; the benchmarks are skipped when it is unset.
func benchBlocklistFiles(b *testing.B) []string {
	b.Helper()
	v := os.Getenv("BLOCKLIST_BENCH_FILES")
	if v == "" {
		b.Skip("BLOCKLIST_BENCH_FILES not set")
	}
	return strings.Split(v, ",")
}

func BenchmarkBlocklistParse(b *testing.B) {
	logger.SetOutput(io.Discard)
	for _, file := range benchBlocklistFiles(b) {
		data, err := os.ReadFile(file)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(file[strings.LastIndexAny(file, `/\`)+1:], func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := parseBlocklist(bytes.NewReader(data), maxBlocklistBytes); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func loadBenchBlocklists(b *testing.B) []*Blocklist {
	b.Helper()
	logger.SetOutput(io.Discard)
	var lists []*Blocklist
	for _, file := range benchBlocklistFiles(b) {
		l := newBlocklist("", file)
		if err := l.Refresh(b.Context()); err != nil {
			b.Fatal(err)
		}
		lists = append(lists, l)
	}
	return lists
}

func benchAddrs(n int, seed uint64) []netip.Addr {
	ips := randomPublicIPs(n, seed)
	addrs := make([]netip.Addr, len(ips))
	for i, ip := range ips {
		addrs[i] = netip.MustParseAddr(ip)
	}
	return addrs
}

// Lookup against the real lists. Random public addresses almost never match,
// which is the common case in production and the slowest (full search).
func BenchmarkBlocklistLookup(b *testing.B) {
	lists := loadBenchBlocklists(b)
	addrs := benchAddrs(100_000, 5)
	for _, l := range lists {
		b.Run(l.name, func(b *testing.B) {
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				i := rand.IntN(len(addrs))
				for pb.Next() {
					l.Contains(addrs[i%len(addrs)])
					i++
				}
			})
		})
	}
	b.Run("all-lists", func(b *testing.B) {
		old := blocklists
		blocklists = lists
		defer func() { blocklists = old }()
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			i := rand.IntN(len(addrs))
			for pb.Next() {
				matchBlocklist(addrs[i%len(addrs)])
				i++
			}
		})
	})
}

// Handler cost with the real lists loaded, compared with
// BenchmarkHandlerCacheHit (same addresses, no blocklists).
func BenchmarkHandlerBlocklistMiss(b *testing.B) {
	benchSetup(b)
	lists := loadBenchBlocklists(b)
	old := blocklists
	blocklists = lists
	defer func() { blocklists = old }()

	ips := randomPublicIPs(500, 1)
	for _, ip := range ips {
		getCountryInfo(netip.MustParseAddr(ip))
	}
	runHandlerBench(b, ips)
}

// Listed addresses are denied before the GeoIP lookup.
func BenchmarkHandlerBlocklistHit(b *testing.B) {
	benchSetup(b)
	lists := loadBenchBlocklists(b)
	old := blocklists
	blocklists = lists
	defer func() { blocklists = old }()

	// Pick addresses from the lists' own ranges.
	var ips []string
	for _, l := range lists {
		for _, r := range l.set.Load().ranges {
			var a [16]byte
			putU128(a[:], r.lo)
			if ip := netip.AddrFrom16(a).Unmap(); ip.Is4() {
				ips = append(ips, ip.String())
			}
		}
	}
	if len(ips) == 0 {
		b.Skip("no IPv4 entries")
	}
	runHandlerBench(b, ips)
}

// Blocklist-only mode: no GeoIP lookup or cache at all.
func BenchmarkHandlerBlocklistOnly(b *testing.B) {
	benchSetup(b)
	lists := loadBenchBlocklists(b)
	oldLists, oldCodes := blocklists, countryCodes
	blocklists, countryCodes = lists, map[string]bool{}
	defer func() { blocklists, countryCodes = oldLists, oldCodes }()
	runHandlerBench(b, randomPublicIPs(200_000, 2))
}

func putU128(dst []byte, v u128) {
	for i := range 8 {
		dst[i] = byte(v.hi >> (56 - 8*i))
		dst[8+i] = byte(v.lo >> (56 - 8*i))
	}
}

// How lookup cost grows with list size, using random prefixes shaped like a
// big aggregate list (/16 to /24).
func BenchmarkBlocklistLookupScaling(b *testing.B) {
	logger.SetOutput(io.Discard)
	addrs := benchAddrs(100_000, 6)
	for _, n := range []int{4_000, 50_000, 500_000} {
		r := rand.New(rand.NewPCG(7, uint64(n)))
		ranges := make([]ipRange, n)
		for i := range ranges {
			a := netip.AddrFrom4([4]byte{byte(1 + r.UintN(222)), byte(r.UintN(256)), byte(r.UintN(256)), 0})
			ranges[i] = prefixRange(netip.PrefixFrom(a, 16+int(r.UintN(9))))
		}
		set := newIPSet(ranges, n)
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			b.ReportMetric(float64(len(set.ranges)), "ranges")
			for i := 0; b.Loop(); i++ {
				set.contains(addrs[i%len(addrs)])
			}
		})
	}
}
