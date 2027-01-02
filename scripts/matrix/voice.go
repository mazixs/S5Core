package main

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync/atomic"
	"time"
)

// Keep cold startup out of both comparison windows.
const (
	voiceCold = iota
	voiceSwitch
	voiceSteady
)

func voicePeriod(at time.Duration) int {
	if at < 5*time.Second {
		return voiceCold
	}
	if at%time.Minute < 5*time.Second {
		return voiceSwitch
	}
	return voiceSteady
}

type voiceTrace struct {
	start     int64
	changes   int
	reordered [3]int
}

// Join delayed closes before computing totals, including on cancellation.
func (g *gameStream) retireUDP(ctx context.Context, pc tickConn) {
	g.receivers.Go(func() {
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		if err := pc.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			g.fail(err)
		}
	})
}

// Voice deadlines start at the scheduled tick. A SOCKS setup delay or a
// skipped tick can miss a deadline even when every sent packet comes back.
func (g *gameStream) voiceSummary(st *stats) {
	if st.Extra == nil {
		st.Extra = make(map[string]float64)
	}
	st.Extra["voice_changes"] = float64(g.voice.changes)
	// Use the schedule to keep a missing window visible even if opening
	// the next socket took more than a full interval.
	windows := int(time.Duration(max(0, g.offered-1)) * g.gap / time.Minute)
	first, misses := make([]float64, windows), make([]float64, windows)
	for i := range first {
		first[i] = -1
	}
	if windows > 0 {
		if st.Marks == nil {
			st.Marks = make(map[string][]float64)
		}
		st.Marks["voice_first_echo_ms"], st.Marks["voice_missed_ticks"] = first, misses
	}
	var periods [3]struct {
		ticks, missed, skipped int
		delays                 []time.Duration
	}
	for i := range g.offered {
		at := time.Duration(i) * g.gap
		which := voicePeriod(at)
		if which == voiceCold {
			continue
		}
		sample := &periods[which]
		sample.ticks++
		us := atomic.LoadInt32(&g.rtt[i])
		idx := int(at/time.Minute) - 1
		var delay time.Duration
		if us >= 0 {
			delay = time.Duration(g.sentAt[i].Load()-g.voice.start) - at + time.Duration(us)*time.Microsecond
			sample.delays = append(sample.delays, delay)
			if which == voiceSwitch {
				elapsed := ms(at%time.Minute + delay)
				if first[idx] < 0 || elapsed < first[idx] {
					first[idx] = elapsed
				}
			}
		} else if g.sentAt[i].Load() == 0 {
			// The association was still opening when this tick was due.
			sample.skipped++
		}
		if us < 0 || delay > 100*time.Millisecond {
			sample.missed++
			if which == voiceSwitch {
				misses[idx]++
			}
		}
	}
	for i, prefix := range []string{"", "voice_switch_", "voice_steady_"} {
		sample := periods[i]
		if sample.ticks == 0 {
			continue
		}
		st.Extra[prefix+"ticks"] = float64(sample.ticks)
		st.Extra[prefix+"lost"] = float64(sample.ticks - len(sample.delays))
		st.Extra[prefix+"skipped"] = float64(sample.skipped)
		st.Extra[prefix+"reordered"] = float64(g.voice.reordered[i])
		st.Extra[prefix+"miss100_pct"] = 100 * float64(sample.missed) / float64(sample.ticks)
		if n := len(sample.delays); n > 0 {
			slices.Sort(sample.delays)
			st.Extra[prefix+"p95_ms"] = ms(sample.delays[95*(n-1)/100])
			st.Extra[prefix+"p99_ms"] = ms(sample.delays[99*(n-1)/100])
			st.Extra[prefix+"max_ms"] = ms(sample.delays[n-1])
		}
	}
}
