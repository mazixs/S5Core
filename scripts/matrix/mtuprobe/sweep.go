package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type sweepResult struct {
	Size     int                         `json:"size"`
	Mode     string                      `json:"mode"`
	Sent     int                         `json:"sent"`
	SendErr  int                         `json:"send_errors,omitempty"`
	ReplyErr int                         `json:"reply_errors,omitempty"`
	Up       int                         `json:"up"`
	UpBad    int                         `json:"up_bad,omitempty"`
	Asked    int                         `json:"asked"`
	Down     int                         `json:"down"`
	DownBad  int                         `json:"down_bad,omitempty"`
	UpDup    int                         `json:"up_duplicates,omitempty"`
	AskDup   int                         `json:"ask_duplicates,omitempty"`
	DownDup  int                         `json:"down_duplicates,omitempty"`
	Kernel   map[string]map[string]int64 `json:"kernel,omitempty"`
	Metrics  map[string]float64          `json:"metrics,omitempty"`
}

type sweepOut struct {
	Echo         string        `json:"echo"`
	SocksHeader  int           `json:"socks_header"`
	N            int           `json:"n"`
	GapUs        int64         `json:"gap_us"`
	WarmupMs     int64         `json:"warmup_ms,omitempty"`
	WarmupFailed bool          `json:"warmup_failed,omitempty"`
	ClosedAt     int           `json:"association_closed_at_size,omitempty"`
	Warmup       sweepResult   `json:"warmup"`
	Results      []sweepResult `json:"results"`
}

type replyCount struct {
	ok, bad, dup int
	seen         sequences
}

// replies counts the answers of the echo by run and size.
type replies struct {
	mu  sync.Mutex
	got map[countKey]*replyCount
}

func (r *replies) add(b []byte) {
	kind, run, size, seq, ok := header(b)
	if !ok || kind != kindBack {
		return
	}
	r.mu.Lock()
	c := r.got[countKey{run, size}]
	if c == nil {
		c = new(replyCount)
		r.got[countKey{run, size}] = c
	}
	if len(b) != size {
		c.bad++
	} else if c.seen.first(seq) {
		c.ok++
	} else {
		c.dup++
	}
	r.mu.Unlock()
}

func (r *replies) collect(result *sweepResult, run uint32, counts map[string]count) {
	sent := counts[strconv.Itoa(result.Size)]
	result.Up, result.UpBad, result.Asked = sent.Up, sent.UpBad, sent.Asked
	result.UpDup, result.AskDup = sent.UpDup, sent.AskDup
	result.ReplyErr = sent.ReplyErr
	r.mu.Lock()
	defer r.mu.Unlock()
	if c := r.got[countKey{run, result.Size}]; c != nil {
		result.Down, result.DownBad, result.DownDup = c.ok, c.bad, c.dup
	}
}

func payloadSizes(spec string) ([]int, error) {
	invalid := fmt.Errorf("invalid payload sizes %q", spec)
	var sizes []int
	if strings.Contains(spec, ":") {
		parts := strings.Split(spec, ":")
		if len(parts) != 3 {
			return nil, invalid
		}
		lo, e1 := strconv.Atoi(parts[0])
		hi, e2 := strconv.Atoi(parts[1])
		step, e3 := strconv.Atoi(parts[2])
		if e1 != nil || e2 != nil || e3 != nil || lo < hdrLen || hi < lo || hi > 65535 || step <= 0 || step > 65535 {
			return nil, invalid
		}
		for size := lo; size <= hi; size += step {
			sizes = append(sizes, size)
		}
		return sizes, nil
	}
	seen := map[int]bool{}
	for field := range strings.SplitSeq(spec, ",") {
		size, err := strconv.Atoi(field)
		if err != nil || size < hdrLen || size > 65535 || seen[size] {
			return nil, invalid
		}
		seen[size] = true
		sizes = append(sizes, size)
	}
	return sizes, nil
}

func runSweep(args []string) {
	fs := flag.NewFlagSet("sweep", flag.ExitOnError)
	socks := fs.String("socks", "", "SOCKS5 address of s5client; empty skips the tunnel")
	echo := fs.String("echo", "", "UDP address of the echo")
	bind := fs.String("bind", "", "local IP of the direct socket")
	mgmt := fs.String("mgmt", "", "base URL of the echo's counts")
	metrics := fs.String("metrics", "", "URL of the server metrics")
	netns := fs.String("netns", "A=self", "namespaces whose counters to read: name=pid,...")
	spec := fs.String("sizes", "1200:1452:4", "payload sizes as first:last:step or a comma-separated list")
	n := fs.Int("n", 200, "datagrams per size, each direction")
	gap := fs.Duration("gap", 500*time.Microsecond, "pause between pairs of datagrams")
	wait := fs.Duration("wait", 400*time.Millisecond, "wait after the last datagram of a size")
	warm := fs.Duration("warmup", 15*time.Second, "longest wait for native in both directions")
	modes := fs.String("modes", "tunnel,direct", "what to measure at each size")
	out := fs.String("out", "", "JSON output")
	must(fs.Parse(args))

	sizes, err := payloadSizes(*spec)
	must(err)
	if *n <= 0 || uint64(*n) > 1<<32 || *gap < 0 || *wait < 0 || *warm < 0 || *mgmt == "" {
		fmt.Fprintln(os.Stderr, "expected a positive -n fitting the sequence space, nonnegative timings and a -mgmt URL")
		os.Exit(2)
	}
	if *socks == "" && *modes == "tunnel,direct" {
		*modes = "direct"
	}
	modesToRun := strings.Split(*modes, ",")
	seen := map[string]bool{}
	for _, mode := range modesToRun {
		if seen[mode] || (mode != "direct" && (mode != "tunnel" || *socks == "")) {
			fmt.Fprintln(os.Stderr, "choose each mode once and supply -socks for tunnel mode")
			os.Exit(2)
		}
		seen[mode] = true
	}
	target, err := probeTarget(*echo)
	must(err)
	h := parseHosts(*netns)
	head := socksHeader(target)
	rep := &replies{got: map[countKey]*replyCount{}}
	res := sweepOut{Echo: *echo, N: *n, GapUs: gap.Microseconds()}
	base := rand.Uint32() &^ 0xff
	runs := map[string]uint32{"tunnel": base + 1, "direct": base + 2}

	var tun *socksUDP
	var closed <-chan struct{}
	var direct *net.UDPConn
	if seen["tunnel"] {
		tun, err = associate(*socks)
		must(err)
		defer tun.Close()
		closed = tun.closed()
		res.SocksHeader = len(head)
		go func() {
			b := make([]byte, 65535)
			for {
				d, err := tun.recv(b, head)
				if err != nil {
					return
				}
				rep.add(d)
			}
		}()
	}
	if seen["direct"] {
		direct, err = directSocket(*bind)
		must(err)
		defer func() { must(direct.Close()) }()
		_ = direct.SetReadBuffer(8 << 20)
		_ = direct.SetWriteBuffer(8 << 20)
		go func() {
			b := make([]byte, 65535)
			for {
				n, from, err := direct.ReadFromUDP(b)
				if err != nil {
					return
				}
				if from.IP.Equal(target.IP) && from.Port == target.Port {
					rep.add(b[:n])
				}
			}
		}()
	}

	payload := make([]byte, 65535)
	for i := range payload {
		payload[i] = byte(i * 7)
	}
	ask := make([]byte, 32)
	wire := make([]byte, 0, 65535+32)
	send := func(mode string, b []byte) error {
		if mode == "tunnel" {
			return tun.send(wire, head, b)
		}
		_, err := direct.WriteToUDP(b, target)
		return err
	}
	// One size of one mode: n datagrams up and n requests for one down, paced.
	measure := func(mode string, run uint32, size, count int) sweepResult {
		r := sweepResult{Size: size, Mode: mode}
		k0 := h.read()
		var m0 map[string]float64
		if mode == "tunnel" {
			m0 = scrape(*metrics)
		}
		start := time.Now()
		for i := 0; i < count; i++ {
			putHeader(payload, kindUp, run, size, uint32(i))
			if send(mode, payload[:size]) != nil {
				r.SendErr++
			}
			putHeader(ask, kindAsk, run, size, uint32(i))
			if send(mode, ask) != nil {
				r.SendErr++
			}
			r.Sent++
			if d := time.Until(start.Add(time.Duration(i+1) * *gap)); d > 0 {
				time.Sleep(d)
			}
		}
		time.Sleep(*wait)
		r.Kernel = kernelDelta(k0, h.read())
		if mode == "tunnel" {
			r.Metrics = metricDelta(m0, scrape(*metrics))
		}
		return r
	}

	const warmupSize = 64
	warmRun := base + 3
	if tun != nil {
		// Native carries application datagrams only once a probe is answered,
		// and the server answers natively once the client says it hears it.
		start := time.Now()
		m0 := scrape(*metrics)
		res.WarmupFailed = *metrics == "" || m0["scrape_error"] != 0
		for i := 0; !res.WarmupFailed; i++ {
			// Discovery replies can outlive discovery. Keep the 50
			// measured warm-up pairs in their own run.
			putHeader(ask, kindAsk, base+4, warmupSize, uint32(i))
			if err := tun.send(wire, head, ask); err != nil {
				res.WarmupFailed = true
				break
			}
			time.Sleep(20 * time.Millisecond)
			if i%5 == 4 {
				d := metricDelta(m0, scrape(*metrics))
				if metric(d, "s5core_native_udp_datagrams_total", `direction="from_client"`, `path="native"`) > 0 &&
					metric(d, "s5core_native_udp_datagrams_total", `direction="to_client"`, `path="native"`) > 0 {
					break
				}
			}
			if time.Since(start) > *warm {
				res.WarmupFailed = true
				break
			}
		}
		res.Warmup = measure("tunnel", warmRun, warmupSize, 50)
		res.WarmupMs = time.Since(start).Milliseconds()
	}

	for _, size := range sizes {
		for _, mode := range modesToRun {
			if mode == "tunnel" && res.ClosedAt == 0 {
				select {
				case <-closed:
					res.ClosedAt = size
				default:
				}
			}
			res.Results = append(res.Results, measure(mode, runs[mode], size, *n))
		}
	}
	time.Sleep(500 * time.Millisecond)
	counts := map[uint32]map[string]count{}
	for _, mode := range modesToRun {
		run := runs[mode]
		counts[run] = fetchCounts(*mgmt, run)
	}
	for i := range res.Results {
		r := &res.Results[i]
		run := runs[r.Mode]
		rep.collect(r, run, counts[run])
	}
	if tun != nil {
		rep.collect(&res.Warmup, warmRun, fetchCounts(*mgmt, warmRun))
	}
	writeJSON(*out, res)
}

func fetchCounts(base string, run uint32) map[string]count {
	body, err := probeBody(httpc, fmt.Sprintf("%s/count?run=%d", base, run), nil)
	must(err)
	defer body.Close()
	out := map[string]count{}
	must(json.NewDecoder(body).Decode(&out))
	if out == nil {
		must(fmt.Errorf("missing echo counts for run %d", run))
	}
	return out
}
