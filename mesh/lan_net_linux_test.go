//go:build linux && !android

package mesh

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func buildNLAttr(typ uint16, val []byte) []byte {
	total := 4 + len(val)
	aligned := (total + 3) &^ 3
	buf := make([]byte, aligned)
	binary.LittleEndian.PutUint16(buf[0:2], uint16(total))
	binary.LittleEndian.PutUint16(buf[2:4], typ)
	copy(buf[4:], val)
	return buf
}

func buildRouteNLMsg(oif uint32, gw [4]byte, hasMetric bool, metric uint32, dstLen uint8, table uint8) syscall.NetlinkMessage {
	data := make([]byte, unix.SizeofRtMsg)
	data[0] = unix.AF_INET // Family
	data[1] = dstLen       // Dst_len
	data[4] = table        // Table

	var oifBytes [4]byte
	binary.LittleEndian.PutUint32(oifBytes[:], oif)
	data = append(data, buildNLAttr(unix.RTA_OIF, oifBytes[:])...)
	data = append(data, buildNLAttr(unix.RTA_GATEWAY, gw[:])...)
	if hasMetric {
		var mBytes [4]byte
		binary.LittleEndian.PutUint32(mBytes[:], metric)
		data = append(data, buildNLAttr(unix.RTA_PRIORITY, mBytes[:])...)
	}
	return syscall.NetlinkMessage{
		Header: syscall.NlMsghdr{Type: unix.RTM_NEWROUTE, Len: uint32(syscall.NLMSG_HDRLEN + len(data))},
		Data:   data,
	}
}

func buildNeighNLMsg(ifindex uint32, state uint16, ip [4]byte, mac []byte) syscall.NetlinkMessage {
	data := make([]byte, 12)
	data[0] = unix.AF_INET
	binary.LittleEndian.PutUint32(data[4:8], ifindex)
	binary.LittleEndian.PutUint16(data[8:10], state)
	data = append(data, buildNLAttr(unix.NDA_DST, ip[:])...)
	if len(mac) > 0 {
		data = append(data, buildNLAttr(unix.NDA_LLADDR, mac)...)
	}
	return syscall.NetlinkMessage{
		Header: syscall.NlMsghdr{Type: unix.RTM_NEWNEIGH, Len: uint32(syscall.NLMSG_HDRLEN + len(data))},
		Data:   data,
	}
}

func TestR1_LinuxNetlinkAndProcParsers(t *testing.T) {
	// 1. Netlink routes: absent RTA_PRIORITY defaults to metric 0 (wins over metric 100),
	// non-main table and non-default routes are ignored.
	msgs := []syscall.NetlinkMessage{
		buildRouteNLMsg(2, [4]byte{192, 168, 1, 254}, true, 100, 0, unix.RT_TABLE_MAIN),
		buildRouteNLMsg(2, [4]byte{192, 168, 1, 1}, false, 0, 0, unix.RT_TABLE_MAIN), // metric 0 must win!
		buildRouteNLMsg(3, [4]byte{10, 0, 0, 1}, true, 10, 24, unix.RT_TABLE_MAIN),   // non-default ignored
		buildRouteNLMsg(4, [4]byte{10, 1, 0, 1}, true, 5, 0, 52),                     // VPN table ignored
	}
	routes := parseLinuxRoutesNetlinkMsgs(msgs)
	if len(routes) != 1 || routes[2].GatewayIP != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("parseLinuxRoutesNetlinkMsgs = %+v, want iface 2 -> 192.168.1.1", routes)
	}

	// 2. Netlink neighbors: REACHABLE/STALE accepted, INCOMPLETE/FAILED/zero-MAC rejected.
	neighMsgs := []syscall.NetlinkMessage{
		buildNeighNLMsg(2, unix.NUD_REACHABLE, [4]byte{192, 168, 1, 1}, []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}),
		buildNeighNLMsg(2, unix.NUD_INCOMPLETE, [4]byte{192, 168, 1, 2}, []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02}),
		buildNeighNLMsg(2, unix.NUD_FAILED, [4]byte{192, 168, 1, 3}, []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x03}),
		buildNeighNLMsg(2, unix.NUD_STALE, [4]byte{192, 168, 1, 4}, []byte{0, 0, 0, 0, 0, 0}),
	}
	neigh := parseLinuxNeighborsNetlinkMsgs(neighMsgs)
	if len(neigh) != 1 || neigh[linuxNeighKey{ifaceIndex: 2, ip: netip.MustParseAddr("192.168.1.1")}] != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("parseLinuxNeighborsNetlinkMsgs = %+v", neigh)
	}

	// 3. /proc/net/route parser.
	procRoute := strings.Join([]string{
		"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT",
		"eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0",
		"eth0\t00000000\tFE01A8C0\t0003\t0\t0\t200\t00000000\t0\t0\t0",
		"eth0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0",
	}, "\n")
	pRoutes := parseLinuxRoutesProc(strings.NewReader(procRoute), func(name string) (int, bool) {
		if name == "eth0" {
			return 2, true
		}
		return 0, false
	})
	if len(pRoutes) != 1 || pRoutes[2].GatewayIP != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("parseLinuxRoutesProc = %+v", pRoutes)
	}

	// 4. /proc/net/arp parser (rejects incomplete flags 0x0 and all-zero MACs).
	procARP := strings.Join([]string{
		"IP address       HW type     Flags       HW address            Mask     Device",
		"192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:01     *        eth0",
		"192.168.1.2      0x1         0x0         aa:bb:cc:dd:ee:02     *        eth0",
		"192.168.1.3      0x1         0x2         00:00:00:00:00:00     *        eth0",
	}, "\n")
	pARP := parseLinuxNeighborsProcARP(strings.NewReader(procARP), func(name string) (int, bool) {
		if name == "eth0" {
			return 2, true
		}
		return 0, false
	})
	if len(pARP) != 1 || pARP[linuxNeighKey{ifaceIndex: 2, ip: netip.MustParseAddr("192.168.1.1")}] != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("parseLinuxNeighborsProcARP = %+v", pARP)
	}
}
