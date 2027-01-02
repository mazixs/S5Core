package main

import (
	"cmp"
	"encoding/binary"
	"slices"
	"time"
)

// Keep the sequence number and send timestamp intact. The optional UDP
// origin uses the next 16 padding bytes and never enlarges a packet.
const tickMarker = "S5clock1"

func stampTick(b []byte, at time.Duration) {
	if len(b) >= 32 && string(b[16:24]) == tickMarker {
		binary.BigEndian.PutUint64(b[24:32], uint64(at))
	}
}

// Only echoed ticks have an origin timestamp. Compare spacing and arrival
// order on that clock, never subtract two different machines' clocks.
func (g *gameStream) originSummary(st *stats) {
	if g.originAt == nil {
		return
	}
	order := make([]int, 0, st.N)
	for seq, at := range g.originAt {
		if at > 0 {
			order = append(order, seq)
		}
	}
	st.Extra["origin_ticks"] = float64(len(order))
	if len(order) < 2 {
		return
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(g.originAt[a], g.originAt[b]) })
	gaps := make([]time.Duration, 0, len(order)-1)
	highest, reordered := order[0], 0
	for i, seq := range order[1:] {
		if seq < highest {
			reordered++
		}
		highest = max(seq, highest)
		gaps = append(gaps, g.originAt[seq]-g.originAt[order[i]])
	}
	slices.Sort(gaps)
	st.Extra["origin_reordered_pct"] = 100 * float64(reordered) / float64(len(order))
	st.Extra["origin_gap_p95_ms"] = ms(gaps[95*(len(gaps)-1)/100])
	st.Extra["origin_gap_p99_ms"] = ms(gaps[99*(len(gaps)-1)/100])
}
