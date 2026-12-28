//go:build linux

package tcpinfo

import (
	"net"
	"syscall"
	"time"
	"unsafe"
)

// Linux socket option constants (avoiding external x/sys dependency).
const (
	sysSolIP          = syscall.IPPROTO_IP
	sysSolIPV6        = syscall.IPPROTO_IPV6
	sysSolTCP         = syscall.IPPROTO_TCP
	sysTCPInfo        = 11 // TCP_INFO on Linux (include/uapi/linux/tcp.h)
	sysIPRecvTTL      = 12 // IP_RECVTTL on Linux
	sysIPTTL          = 2  // IP_TTL control message type on Linux
	sysIPV6RecvHopLim = 51 // IPV6_RECVHOPLIMIT on Linux
	sysIPV6HopLimit   = 52 // IPV6_HOPLIMIT control message type on Linux
)

// linuxTCPInfo mirrors the stable prefix of struct tcp_info from Linux UAPI
// (<linux/tcp.h>) up through tcpi_rcv_space. Using exact fixed-width fields
// ensures safe, CGo-free getsockopt decoding on amd64/arm64 Linux.
type linuxTCPInfo struct {
	State       uint8
	CAState     uint8
	Retransmits uint8
	Probes      uint8
	Backoff     uint8
	Options     uint8
	WScale      uint8 // snd_wscale:4, rcv_wscale:4
	Flags       uint8 // delivery_rate_app_limited:1, fastopen_client_fail:2, ...

	RTO     uint32
	ATO     uint32
	SndMSS  uint32
	RcvMSS  uint32

	Unacked uint32
	Sacked  uint32
	Lost    uint32
	Retrans uint32
	Fackets uint32

	LastDataSent uint32
	LastAckSent  uint32
	LastDataRecv uint32
	LastAckRecv  uint32

	PMTU        uint32
	RcvSSTresh  uint32
	RTT         uint32 // microseconds
	RTTVar      uint32 // microseconds
	SndSSTresh  uint32
	SndCwnd     uint32
	AdvMSS      uint32
	Reordering  uint32
	RcvRTT      uint32
	RcvSpace    uint32
	TotalRetrans uint32
}

func inspectPlatform(conn net.Conn) Metrics {
	m := Metrics{
		AcceptTime: time.Now(),
		Platform:   "linux-tcpinfo",
	}

	tcpConn, ok := unwrapTCPConn(conn)
	if !ok {
		return m
	}

	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return m
	}

	var info linuxTCPInfo
	var infoErr error
	ctrlErr := rawConn.Control(func(fd uintptr) {
		infoLen := uint32(unsafe.Sizeof(info))
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(sysSolTCP),
			uintptr(sysTCPInfo),
			uintptr(unsafe.Pointer(&info)),
			uintptr(unsafe.Pointer(&infoLen)),
			0,
		)
		if errno != 0 {
			infoErr = errno
		}
	})

	if ctrlErr == nil && infoErr == nil {
		m.Available = true
		m.RTTMicros = info.RTT
		m.RTTVarMicros = info.RTTVar
		m.SendMSS = info.SndMSS
		m.RcvSpace = info.RcvSpace
	}

	if ttl, ok := readTTLPlatform(tcpConn); ok {
		m.TTLAvailable = true
		m.TTL = ttl
	}

	return m
}

func configureSocketPlatform(network, _ string, rawConn syscall.RawConn) error {
	var setErr error
	err := rawConn.Control(func(fd uintptr) {
		// Enable IP_RECVTTL for IPv4 and dual-stack sockets.
		if err := syscall.SetsockoptInt(int(fd), sysSolIP, sysIPRecvTTL, 1); err != nil && setErr == nil {
			// Ignore for pure ipv6 sockets; caller checks network.
			if network != "tcp6" {
				setErr = err
			}
		}
		// Enable IPV6_RECVHOPLIMIT for IPv6 / dual-stack sockets.
		if network == "tcp6" || network == "tcp" {
			if err := syscall.SetsockoptInt(int(fd), sysSolIPV6, sysIPV6RecvHopLim, 1); err != nil && setErr == nil {
				setErr = err
			}
		}
	})
	if err != nil {
		return err
	}
	return setErr
}

// readTTLPlatform reads incoming IPv4 TTL or IPv6 Hop Limit via MSG_PEEK | MSG_DONTWAIT
// ancillary control messages on the accepted TCP socket when supported by the kernel.
func readTTLPlatform(conn net.Conn) (uint8, bool) {
	tcpConn, ok := unwrapTCPConn(conn)
	if !ok {
		return 0, false
	}

	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return 0, false
	}

	var ttl uint8
	var found bool
	oob := make([]byte, 128)
	buf := make([]byte, 1)

	_ = rawConn.Control(func(fd uintptr) {
		_, oobn, _, _, recvErr := syscall.Recvmsg(int(fd), buf, oob, syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
		if recvErr != nil || oobn <= 0 {
			return
		}
		cmsgs, parseErr := syscall.ParseSocketControlMessage(oob[:oobn])
		if parseErr != nil {
			return
		}
		for _, cmsg := range cmsgs {
			if cmsg.Header.Level == sysSolIP && cmsg.Header.Type == sysIPTTL && len(cmsg.Data) >= 1 {
				ttl = cmsg.Data[0]
				found = ttl > 0
				return
			}
			if cmsg.Header.Level == sysSolIPV6 && cmsg.Header.Type == sysIPV6HopLimit && len(cmsg.Data) >= 1 {
				ttl = cmsg.Data[0]
				found = ttl > 0
				return
			}
		}
	})

	return ttl, found
}

func unwrapTCPConn(conn net.Conn) (*net.TCPConn, bool) {
	if conn == nil {
		return nil, false
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		return tc, true
	}
	if u, ok := conn.(interface{ NetConn() net.Conn }); ok {
		return unwrapTCPConn(u.NetConn())
	}
	return nil, false
}
