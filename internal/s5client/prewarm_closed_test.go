//go:build unix || windows

package s5client

import "testing"

func TestALocallyClosedSpareIsNotReused(t *testing.T) {
	client, _ := tcpPair(t)
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if !hungUp(client) {
		t.Fatal("a locally closed spare was considered available")
	}
}
