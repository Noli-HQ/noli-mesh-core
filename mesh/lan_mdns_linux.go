//go:build linux && !android

package mesh

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func openMDNSInterfaceSocket(iface mdnsBoundIface) (*net.UDPConn, error) {
	localIP := iface.localIP.Unmap()
	if !localIP.Is4() {
		return nil, net.InvalidAddrError("IPv4 local address required")
	}
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			err := c.Control(func(fd uintptr) {
				if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); e != nil {
					sockErr = e
					return
				}
				// SO_REUSEPORT allows peaceful coexistence with Avahi / systemd-resolved.
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
				// IP_PKTINFO is mandatory to verify the receiving interface index;
				// fail closed if unavailable.
				if e := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1); e != nil {
					sockErr = e
					return
				}
				// Prevent delivery of multicast joined by other processes (e.g.
				// Avahi/systemd-resolved) on untrusted interfaces.
				if e := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_ALL, 0); e != nil {
					sockErr = e
					return
				}
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_TTL, 255)
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_LOOP, 1)
				ip4 := localIP.As4()
				if e := unix.SetsockoptInet4Addr(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_IF, ip4); e != nil {
					sockErr = e
					return
				}
				mreq := &unix.IPMreqn{
					Multiaddr: [4]byte{224, 0, 0, 251},
					Address:   ip4,
					Ifindex:   int32(iface.ifaceIndex),
				}
				if e := unix.SetsockoptIPMreqn(int(fd), unix.IPPROTO_IP, unix.IP_ADD_MEMBERSHIP, mreq); e != nil {
					sockErr = e
					return
				}
			})
			if err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(context.Background(), "udp4", ":5353")
	if err != nil {
		return nil, err
	}
	udp, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, net.InvalidAddrError("expected UDPConn")
	}
	return udp, nil
}

func readMDNSPacket(conn *net.UDPConn, buf, oob []byte, expectedIface int, subnet netip.Prefix) (int, *net.UDPAddr, bool, error) {
	n, oobn, _, src, err := conn.ReadMsgUDP(buf, oob)
	if err != nil {
		return 0, nil, false, err
	}
	// Strictly require IP_PKTINFO matching expectedIface (fail closed when
	// absent or mismatched) so packets from untrusted interfaces are discarded.
	if oobn <= 0 {
		return 0, nil, false, nil
	}
	msgs, parseErr := unix.ParseSocketControlMessage(oob[:oobn])
	if parseErr != nil {
		return 0, nil, false, nil
	}
	matchedIface := false
	for _, m := range msgs {
		if m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_PKTINFO && len(m.Data) >= int(unsafe.Sizeof(unix.Inet4Pktinfo{})) {
			pi := (*unix.Inet4Pktinfo)(unsafe.Pointer(&m.Data[0]))
			if int(pi.Ifindex) != expectedIface {
				return 0, nil, false, nil
			}
			matchedIface = true
			break
		}
	}
	if !matchedIface {
		return 0, nil, false, nil
	}
	if src == nil || !remoteIPInSubnet(src.IP, subnet) {
		return 0, nil, false, nil
	}
	return n, src, true, nil
}
