//go:build windows

package mesh

import (
	"context"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/windows"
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
				handle := windows.Handle(fd)
				if e := windows.SetsockoptInt(handle, windows.SOL_SOCKET, windows.SO_REUSEADDR, 1); e != nil {
					sockErr = e
					return
				}
				_ = windows.SetsockoptInt(handle, windows.IPPROTO_IP, windows.IP_MULTICAST_TTL, 255)
				_ = windows.SetsockoptInt(handle, windows.IPPROTO_IP, windows.IP_MULTICAST_LOOP, 1)
				ip4 := localIP.As4()
				if e := windows.SetsockoptInet4Addr(handle, windows.IPPROTO_IP, windows.IP_MULTICAST_IF, ip4); e != nil {
					sockErr = e
					return
				}
				mreq := &windows.IPMreq{
					Multiaddr: [4]byte{224, 0, 0, 251},
					Interface: ip4,
				}
				if e := windows.SetsockoptIPMreq(handle, windows.IPPROTO_IP, windows.IP_ADD_MEMBERSHIP, mreq); e != nil {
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
	// Bind directly to the trusted interface's local IPv4 address (not 0.0.0.0)
	// alongside IP_ADD_MEMBERSHIP on localIP so Windows delivers multicast
	// traffic strictly from that trusted interface (preventing cross-interface
	// leakage from Public Wi-Fi sharing the same RFC 1918 subnet).
	pc, err := lc.ListenPacket(context.Background(), "udp4", net.JoinHostPort(localIP.String(), "5353"))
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

func readMDNSPacket(conn *net.UDPConn, buf, _ []byte, _ int, subnet netip.Prefix) (int, *net.UDPAddr, bool, error) {
	n, src, err := conn.ReadFromUDP(buf)
	if err != nil {
		return 0, nil, false, err
	}
	if src == nil || !remoteIPInSubnet(src.IP, subnet) {
		return 0, nil, false, nil
	}
	return n, src, true, nil
}
