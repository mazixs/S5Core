package tcptune

import (
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// sioTCPInfo is SIO_TCP_INFO; version 0 of its answer, TCP_INFO_v0, is
// there since Windows 10 1703 and needs no privilege.
const (
	sioTCPInfo   = windows.IOC_INOUT | windows.IOC_VENDOR | 39
	tcpInfoV0Len = 88
)

type tcpInfoV0 [tcpInfoV0Len]byte

func (b *tcpInfoV0) read(sc syscall.Conn) error {
	var version, n uint32
	err := control(sc, func(fd uintptr) error {
		return windows.WSAIoctl(windows.Handle(fd), sioTCPInfo, (*byte)(unsafe.Pointer(&version)), 4, &b[0], tcpInfoV0Len, &n, nil, 0)
	})
	if err != nil {
		return err
	}
	if n != tcpInfoV0Len {
		return errShortInfo
	}
	return nil
}

func countersOf(sc syscall.Conn) (Counters, error) {
	var b tcpInfoV0
	if err := b.read(sc); err != nil {
		return Counters{}, err
	}
	return decodeTCPInfoV0(&b), nil
}

// PeerClosed reports whether a previously established Windows socket has
// started closing. A FIN can follow unread TLS records on a spare connection.
// Querying its TCP state leaves those records intact.
func PeerClosed(c net.Conn) bool {
	sc, err := Socket(c)
	if err != nil {
		return false
	}
	var b tcpInfoV0
	if err := b.read(sc); err != nil {
		return errors.Is(err, net.ErrClosed) || errors.Is(err, windows.WSAENOTCONN) || errors.Is(err, windows.WSAECONNRESET)
	}
	// TCP_INFO_v0 starts with a TCPSTATE (mstcpip.h), distinct from the MIB
	// and Linux state numbers. Ignore unrecognized values.
	// https://learn.microsoft.com/en-us/windows/win32/api/mstcpip/ne-mstcpip-tcpstate
	const closed, finWait1, timeWait = 0, 5, 10
	state := binary.LittleEndian.Uint32(b[:])
	return state == closed || (state >= finWait1 && state <= timeWait)
}

// decodeTCPInfoV0 maps TCP_INFO_v0 onto the fields that mean the same as on
// Linux, and onto the ones of its own. Its state has another numbering and
// is left out.
func decodeTCPInfoV0(b *tcpInfoV0) Counters {
	u32 := func(off int) uint32 { return binary.LittleEndian.Uint32(b[off:]) }
	u64 := func(off int) uint64 { return binary.LittleEndian.Uint64(b[off:]) }
	return Counters{
		Has: CounterRTT | CounterMinRTT | CounterInFlightBytes | CounterCongestionWindowBytes |
			CounterSendWindow | CounterReceiveWindow | CounterBytesSent | CounterBytesReceived |
			CounterBytesRetrans | CounterTimeoutEpisodes,
		RTT:                   time.Duration(u32(20)) * time.Microsecond,
		MinRTT:                time.Duration(u32(24)) * time.Microsecond,
		InFlightBytes:         u32(28),
		CongestionWindowBytes: u32(32),
		SendWindow:            u32(36),
		ReceiveWindow:         u32(40),
		BytesSent:             u64(48),
		BytesReceived:         u64(56),
		BytesRetrans:          uint64(u32(68)),
		TimeoutEpisodes:       u32(80),
	}
}
