// Probe a disposable Keenetic guest's actual DNS listener and the resulting live ipset.
package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const setName = "mt_12345678_4"

type sample struct {
	name, ip string
	want     bool
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR", err)
		os.Exit(1)
	}
}
func check(ok bool, f string, args ...any) {
	if !ok {
		must(fmt.Errorf(f, args...))
	}
}
func parse(s string) int { x, e := strconv.Atoi(s); must(e); return x }
func snapshot() map[string]bool {
	out, e := exec.Command("ipset", "save", setName).CombinedOutput()
	check(e == nil, "ipset save %s: %v %s", setName, e, out)
	found := false
	ips := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		a := strings.Fields(line)
		if len(a) < 3 || a[1] != setName {
			continue
		}
		if a[0] == "create" && a[2] == "hash:net" {
			found = true
		}
		if a[0] == "add" {
			ips[strings.TrimSuffix(a[2], "/32")] = true
		}
	}
	check(found, "missing hash:net %s, output %s", setName, out[:min(len(out), 180)])
	return ips
}

const zones = 65521

var digits = 7
var scatter = os.Getenv("SCATTER") == "1"

func hostFor(i int) string {
	if scatter {
		return fmt.Sprintf("%016x", uint64(i)*6364136223846793005)
	}
	return fmt.Sprintf("h%0*d", digits, i)
}

func hostNumber(host string) (int, bool) {
	if scatter {
		x, err := strconv.ParseUint(host, 16, 64)
		// Undo the fixture's permutation modulo 2^64 before checking the zone.
		v := x * 0xc097ef87329e28a5
		return int(v), err == nil && v <= 100000000
	}
	if len(host) < digits+1 || host[0] != 'h' {
		return 0, false
	}
	v, err := strconv.Atoi(host[1:])
	return v, err == nil
}

// Independent suffix check for generated positive and negative expectations.
// Parse the two trailing labels before .test and reject padding or zone mismatches.
func expected(name string, lo, hi int, diverse bool) bool {
	labels := strings.Split(strings.ToLower(strings.TrimSuffix(name, ".")), ".")
	n := len(labels)
	if n < 2 || labels[n-1] != "test" {
		return false
	}
	zone := labels[n-2]
	if zone == "control" {
		return true
	}
	if n < 3 {
		return false
	}
	host := labels[n-3]
	v, valid := hostNumber(host)
	if !valid || v < lo || v >= hi || host != hostFor(v) {
		return false
	}
	if !diverse {
		return zone == "bench"
	}
	if !strings.HasPrefix(zone, "zone") || len(zone) != 9 {
		return false
	}
	z, err := strconv.Atoi(zone[4:])
	return err == nil && z >= 0 && z < zones && (v-z)%zones == 0
}

func main() {
	check(len(os.Args) == 4 || (len(os.Args) == 5 && os.Args[4] == "--selftest"), "usage: probe PHASE(1..254) FIRST EXCLUSIVE_END [--selftest]")
	self := len(os.Args) == 5 && os.Args[4] == "--selftest"
	phase, lo, hi := parse(os.Args[1]), parse(os.Args[2]), parse(os.Args[3])
	maxID := 9999999
	if os.Getenv("WIDE") == "1" {
		digits = 8
		maxID = 100000000
	}
	check(phase >= 1 && phase <= 254 && lo >= 0 && hi >= lo && hi <= maxID+1, "invalid phase or range")
	profile := os.Getenv("DIVERSE")
	check(profile == "" || profile == "0" || profile == "1", "DIVERSE must be 0 or 1")
	diverse := profile == "1" || scatter
	suffix := func(v int) string {
		if diverse {
			return fmt.Sprintf("zone%05d.test", v%zones)
		}
		return "bench.test"
	}
	domainFor := func(v int) string { return hostFor(v) + "." + suffix(v) }
	selected := func(v int) bool { return v >= lo && v < hi }
	samples := []sample{}
	answers := map[string]net.IP{}
	add := func(domain string, want bool) {
		key := strings.ToLower(domain) + "."
		check(expected(key, lo, hi, diverse) == want, "inconsistent expectation for %s (want %t)", key, want)
		if _, ok := answers[key]; ok {
			return
		}
		n := len(samples) + 1
		check(n <= 254, "too many samples")
		ip := net.IPv4(198, 18, byte(phase), byte(n)).To4()
		answers[key] = ip
		samples = append(samples, sample{domain + ".", ip.String(), want})
	}
	add("control.test", true)
	add(domainFor(0), selected(0))
	add("www."+domainFor(1999999), selected(1999999))
	add(domainFor(2000000), selected(2000000))
	if diverse {
		// Check a deliberately mismatched zone via both snapshot and ipset test.
		add(hostFor(1999999)+"."+suffix(2000000), false)
	}
	for _, domain := range []string{"notcontrol.test", "xcontrol.test", suffix(0), "x" + domainFor(1999999), domainFor(0) + ".invalid", "h1999999.test", "h" + strings.Repeat("0", digits+1) + "." + suffix(0), domainFor(2000001) + ".invalid"} {
		add(domain, false)
	}
	add("www.control.test", true)
	edges := []int{0, 1, 2, 9, 10, 63, 64, 255, 256, 511, 512, 513, 1023, 1024, 999999, 1000000, 1999998, 1999999, 2000000, 2000001, lo - 1, lo, hi - 1, hi}
	if diverse {
		// Same host in a neighboring, otherwise valid zone; repeated zone
		// numbers at a modulo boundary; and proper suffixes of valid names.
		edges = append(edges, zones-1, zones, zones+1, 2*zones-1, 2*zones, 2*zones+1)
		for _, v := range []int{0, 1, zones - 1, zones, zones + 1, 2 * zones, 999999, 1999999, 2000000, lo, hi - 1} {
			if v < 0 || v > maxID {
				continue
			}
			wrong := hostFor(v) + "." + suffix(v+1)
			add(wrong, false)
			add("www."+wrong, false)
			add(suffix(v), false)
		}
		for _, domain := range []string{"h0000000.zone65521.test", "h0000000.zone0000.test", "h0000000.bench.test", "h0065521.zone00000.test.invalid", "h1999999.bench.test", "h0065521.xzone00000.test"} {
			add(domain, false)
		}
	}
	for _, v := range edges {
		if v < 0 || v > maxID {
			continue
		}
		host := domainFor(v)
		add(host, v >= lo && v < hi)
		add("sub.www."+host, v >= lo && v < hi)
	}
	if hi > lo {
		for i := 0; i < 90; i++ {
			v := lo + int(int64(hi-lo)*int64(i*2+1)/180)
			host := domainFor(v)
			if i%2 != 0 {
				host = "child." + host
			}
			if i%7 == 0 {
				host = strings.ToUpper(host)
			}
			add(host, true)
		}
	}
	for i := 0; i < 44; i++ {
		add(domainFor(hi+1+13*i), false)
	}
	if !self {
		before := snapshot()
		for _, s := range samples {
			check(!before[s.ip], "phase %d already present in set (%s), use a fresh phase", phase, s.ip)
		}
	}
	upstream := "127.0.0.1:5399"
	target := "127.0.0.1:3553"
	if self {
		upstream = "127.0.0.1:39439"
		target = upstream
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		reply := new(dns.Msg)
		reply.SetReply(req)
		reply.Compress = true
		reply.Authoritative = true
		if len(req.Question) == 1 {
			q := req.Question[0]
			ip := answers[strings.ToLower(q.Name)]
			if q.Qtype == dns.TypeA && ip != nil {
				reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 600}, A: ip}}
			} else {
				reply.Rcode = dns.RcodeNameError
			}
		}
		_ = w.WriteMsg(reply)
	})
	udp, e := net.ListenPacket("udp4", upstream)
	must(e)
	tcp, e := net.Listen("tcp4", upstream)
	must(e)
	for _, srv := range []*dns.Server{{PacketConn: udp, Handler: handler}, {Listener: tcp, Handler: handler}} {
		go func() { must(srv.ActivateAndServe()) }()
	}
	if diverse {
		fmt.Println("DIVERSE=1 ZONES=65521")
	}
	fmt.Printf("PHASE=%d RANGE=[%d,%d) SAMPLES=%d\n", phase, lo, hi, len(samples))
	// Keep one UDP source port per phase. Creating a socket for every question
	// can collide with an earlier conntrack entry in the guest. Keep TCP
	// independent, and surface every transport error without retrying.
	u := dns.Client{Net: "udp", Timeout: 6 * time.Second}
	conn, err := u.Dial(target)
	must(err)
	defer conn.Close()
	started := time.Now()
	hits, ntcp := 0, 0
	for i, s := range samples {
		proto := "udp"
		if i%4 == 2 {
			proto = "tcp"
			ntcp++
		}
		c := dns.Client{Net: proto, Timeout: 6 * time.Second}
		q := new(dns.Msg)
		q.SetQuestion(s.name, dns.TypeA)
		var r *dns.Msg
		if proto == "udp" {
			r, _, e = u.ExchangeWithConn(q, conn)
		} else {
			r, _, e = c.Exchange(q, target)
		}
		check(e == nil, "query #%d %s %s: %v", i, proto, s.name, e)
		check(r.Rcode == dns.RcodeSuccess && len(r.Answer) == 1, "unexpected answer for %s: %v", s.name, r)
		a, ok := r.Answer[0].(*dns.A)
		check(ok && a.A.String() == s.ip, "expected %s for %s, got %v", s.ip, s.name, r.Answer[0])
		if s.want {
			hits++
		}
	}
	elapsed := time.Since(started)
	if !self {
		time.Sleep(200 * time.Millisecond)
		out := snapshot()
		bad := 0
		for i, s := range samples {
			present := out[s.ip]
			if present != s.want {
				bad++
			}
			if i < 5 || present != s.want {
				fmt.Printf("DNS %s %s expected=%t member=%t\n", s.name, s.ip, s.want, present)
			}
		}
		check(bad == 0, "%d ipset discrepancies", bad)
		for _, s := range samples[:5] {
			b, e := exec.Command("ipset", "test", setName, s.ip).CombinedOutput()
			// The negative check requires an explicit kernel nonmembership answer.
			if s.want {
				check(e == nil, "ipset test %s: %v %s", s.ip, e, b)
			} else {
				check(e != nil && bytes.Contains(b, []byte("is NOT in set")), "ipset negative %s: %v %s", s.ip, e, b)
			}
		}
	} else {
		for _, s := range samples[:5] {
			fmt.Printf("SELFTEST %s expected=%t\n", s.name, s.want)
		}
		fmt.Println("SELFTEST DIRECT DNS ONLY")
	}
	fmt.Printf("PASS phase=%d udp=%d tcp=%d matched=%d unmatched=%d query_ms=%d\n", phase, len(samples)-ntcp, ntcp, hits, len(samples)-hits, elapsed.Milliseconds())
}
