//go:build linux && !android

package mesh

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func platformInterfaceGateways() map[int]platformGatewayInfo {
	gws := readLinuxRoutesNetlink()
	if len(gws) == 0 {
		gws = readLinuxRoutesProc()
	}
	if len(gws) == 0 {
		return gws
	}
	neigh := readLinuxNeighborsNetlink()
	if len(neigh) == 0 {
		neigh = readLinuxNeighborsProcARP()
	}
	for idx, info := range gws {
		if mac, ok := neigh[linuxNeighKey{ifaceIndex: idx, ip: info.GatewayIP}]; ok {
			info.GatewayMAC = mac
			gws[idx] = info
		}
	}
	return gws
}

type linuxNeighKey struct {
	ifaceIndex int
	ip         netip.Addr
}

func netlinkDump(msgType uint16, body []byte) ([]syscall.NetlinkMessage, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2})
	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Bind(fd, sa); err != nil {
		return nil, err
	}
	hdrLen := syscall.NLMSG_HDRLEN
	totalLen := hdrLen + len(body)
	req := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(req[0:4], uint32(totalLen))
	binary.LittleEndian.PutUint16(req[4:6], msgType)
	binary.LittleEndian.PutUint16(req[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.LittleEndian.PutUint32(req[8:12], 1)
	copy(req[hdrLen:], body)
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	buf := make([]byte, 64*1024)
	var all []syscall.NetlinkMessage
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return all, err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return all, err
		}
		done := false
		for _, m := range msgs {
			if m.Header.Type == unix.NLMSG_DONE {
				done = true
				break
			}
			if m.Header.Type == unix.NLMSG_ERROR {
				done = true
				break
			}
			all = append(all, m)
		}
		if done {
			break
		}
	}
	return all, nil
}

func readLinuxRoutesNetlink() map[int]platformGatewayInfo {
	// rtmsg header: 12 bytes, Family = AF_INET
	var body [12]byte
	body[0] = unix.AF_INET
	msgs, err := netlinkDump(unix.RTM_GETROUTE, body[:])
	if err != nil {
		return nil
	}
	return parseLinuxRoutesNetlinkMsgs(msgs)
}

func parseLinuxRoutesNetlinkMsgs(msgs []syscall.NetlinkMessage) map[int]platformGatewayInfo {
	out := make(map[int]platformGatewayInfo)
	bestMetric := make(map[int]uint32)
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWROUTE || len(m.Data) < unix.SizeofRtMsg {
			continue
		}
		rtm := (*unix.RtMsg)(unsafe.Pointer(&m.Data[0]))
		// Default IPv4 route (dst_len == 0) in main table (avoid VPN policy tables).
		if rtm.Family != unix.AF_INET || rtm.Dst_len != 0 || rtm.Table != unix.RT_TABLE_MAIN {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			continue
		}
		var oif int
		var gw netip.Addr
		// In Linux routing, an absent RTA_PRIORITY attribute means metric 0.
		var metric uint32
		for _, a := range attrs {
			switch a.Attr.Type {
			case unix.RTA_OIF:
				if len(a.Value) == 4 {
					oif = int(binary.LittleEndian.Uint32(a.Value))
				}
			case unix.RTA_GATEWAY:
				if len(a.Value) == 4 {
					gw = netip.AddrFrom4([4]byte{a.Value[0], a.Value[1], a.Value[2], a.Value[3]})
				}
			case unix.RTA_PRIORITY:
				if len(a.Value) == 4 {
					metric = binary.LittleEndian.Uint32(a.Value)
				}
			}
		}
		if oif > 0 && gw.IsValid() {
			if prev, exists := bestMetric[oif]; !exists || metric < prev {
				bestMetric[oif] = metric
				out[oif] = platformGatewayInfo{GatewayIP: gw}
			}
		}
	}
	return out
}

func readLinuxNeighborsNetlink() map[linuxNeighKey]string {
	// ndmsg header: 12 bytes, Family = AF_INET
	var body [12]byte
	body[0] = unix.AF_INET
	msgs, err := netlinkDump(unix.RTM_GETNEIGH, body[:])
	if err != nil {
		return nil
	}
	return parseLinuxNeighborsNetlinkMsgs(msgs)
}

func parseLinuxNeighborsNetlinkMsgs(msgs []syscall.NetlinkMessage) map[linuxNeighKey]string {
	out := make(map[linuxNeighKey]string)
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWNEIGH || len(m.Data) < 12 {
			continue
		}
		family := m.Data[0]
		if family != unix.AF_INET {
			continue
		}
		ifindex := int(binary.LittleEndian.Uint32(m.Data[4:8]))
		state := binary.LittleEndian.Uint16(m.Data[8:10])
		// Strictly reject NUD_INCOMPLETE (0x01), NUD_FAILED (0x20), NUD_NONE (0x00).
		validState := unix.NUD_REACHABLE | unix.NUD_STALE | unix.NUD_DELAY | unix.NUD_PROBE | unix.NUD_PERMANENT
		if state&uint16(validState) == 0 || state&(unix.NUD_INCOMPLETE|unix.NUD_FAILED) != 0 {
			continue
		}
		attrs := parseNdaAttrs(m.Data[12:])
		var ip netip.Addr
		var mac string
		for _, a := range attrs {
			switch a.typ {
			case unix.NDA_DST:
				if len(a.val) == 4 {
					ip = netip.AddrFrom4([4]byte{a.val[0], a.val[1], a.val[2], a.val[3]})
				}
			case unix.NDA_LLADDR:
				if len(a.val) == 6 {
					if norm, ok := normalizeMAC(net.HardwareAddr(a.val).String()); ok {
						mac = norm
					}
				}
			}
		}
		if ifindex > 0 && ip.IsValid() && mac != "" {
			out[linuxNeighKey{ifaceIndex: ifindex, ip: ip}] = mac
		}
	}
	return out
}

type rawNLAttr struct {
	typ uint16
	val []byte
}

func parseNdaAttrs(b []byte) []rawNLAttr {
	var out []rawNLAttr
	for len(b) >= 4 {
		l := int(binary.LittleEndian.Uint16(b[0:2]))
		t := binary.LittleEndian.Uint16(b[2:4])
		if l < 4 || l > len(b) {
			break
		}
		out = append(out, rawNLAttr{typ: t, val: b[4:l]})
		aligned := (l + 3) &^ 3
		if aligned >= len(b) {
			break
		}
		b = b[aligned:]
	}
	return out
}

func readLinuxRoutesProc() map[int]platformGatewayInfo {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil
	}
	defer f.Close()
	return parseLinuxRoutesProc(f, func(name string) (int, bool) {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return 0, false
		}
		return iface.Index, true
	})
}

func parseLinuxRoutesProc(r io.Reader, lookupIface func(string) (int, bool)) map[int]platformGatewayInfo {
	out := make(map[int]platformGatewayInfo)
	bestMetric := make(map[int]int)
	sc := bufio.NewScanner(r)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 || fields[1] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&0x3 != 0x3 { // RTF_UP | RTF_GATEWAY
			continue
		}
		gwHex, err := strconv.ParseUint(fields[2], 16, 32)
		if err != nil || gwHex == 0 {
			continue
		}
		var ipBytes [4]byte
		binary.LittleEndian.PutUint32(ipBytes[:], uint32(gwHex))
		gw := netip.AddrFrom4(ipBytes)
		idx, ok := lookupIface(fields[0])
		if !ok || idx <= 0 {
			continue
		}
		metric, _ := strconv.Atoi(fields[6])
		if prev, exists := bestMetric[idx]; !exists || metric < prev {
			bestMetric[idx] = metric
			out[idx] = platformGatewayInfo{GatewayIP: gw}
		}
	}
	return out
}

func readLinuxNeighborsProcARP() map[linuxNeighKey]string {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return nil
	}
	defer f.Close()
	return parseLinuxNeighborsProcARP(f, func(name string) (int, bool) {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return 0, false
		}
		return iface.Index, true
	})
}

func parseLinuxNeighborsProcARP(r io.Reader, lookupIface func(string) (int, bool)) map[linuxNeighKey]string {
	out := make(map[linuxNeighKey]string)
	sc := bufio.NewScanner(r)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 {
			continue
		}
		flags, err := strconv.ParseUint(strings.TrimPrefix(fields[2], "0x"), 16, 32)
		if err != nil || flags&0x2 == 0 { // ATF_COM (completed ARP entry)
			continue
		}
		ip, err := netip.ParseAddr(fields[0])
		if err != nil || !ip.Is4() {
			continue
		}
		mac, ok := normalizeMAC(fields[3])
		if !ok {
			continue
		}
		idx, ok := lookupIface(fields[5])
		if !ok || idx <= 0 {
			continue
		}
		out[linuxNeighKey{ifaceIndex: idx, ip: ip}] = mac
	}
	return out
}
