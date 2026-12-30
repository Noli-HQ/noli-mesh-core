//go:build darwin && !ios

package mesh

import (
	"encoding/binary"
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	darwinRTA_DST     = 0x1
	darwinRTA_GATEWAY = 0x2
	darwinRTA_NETMASK = 0x4
	darwinRTF_UP      = 0x1
	darwinRTF_GATEWAY = 0x2
	darwinRTF_HOST    = 0x4
	darwinRTF_LLINFO  = 0x400
)

func alignSockaddr(saLen int) int {
	if saLen <= 0 {
		return 4
	}
	return (saLen + 3) &^ 3
}

func parseDarwinSockaddrs(data []byte, addrsMask int32) map[int32][]byte {
	out := make(map[int32][]byte)
	off := 0
	for bit := uint(0); bit < 8 && off < len(data); bit++ {
		flag := int32(1 << bit)
		if addrsMask&flag == 0 {
			continue
		}
		if off+2 > len(data) {
			break
		}
		saLen := int(data[off])
		step := alignSockaddr(saLen)
		end := off + saLen
		if end > len(data) {
			end = len(data)
		}
		if saLen > 0 {
			out[flag] = data[off:end]
		}
		off += step
	}
	return out
}

func darwinSockaddrIPv4(sa []byte) (netip.Addr, bool) {
	if len(sa) < 8 || sa[1] != unix.AF_INET {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte{sa[4], sa[5], sa[6], sa[7]}), true
}

func darwinSockaddrMAC(sa []byte) (string, bool) {
	// struct sockaddr_dl: [0]=len, [1]=AF_LINK, [2..3]=index, [4]=type, [5]=nlen, [6]=alen, [7]=slen, [8..]=data
	if len(sa) < 8 || sa[1] != unix.AF_LINK {
		return "", false
	}
	nlen := int(sa[5])
	alen := int(sa[6])
	if alen != 6 || 8+nlen+alen > len(sa) {
		return "", false
	}
	hw := net.HardwareAddr(sa[8+nlen : 8+nlen+alen])
	return normalizeMAC(hw.String())
}

func platformInterfaceGateways() map[int]platformGatewayInfo {
	gws := make(map[int]platformGatewayInfo)
	// 1. Read IPv4 routing table via CTL_NET / PF_ROUTE / 0 / AF_INET / NET_RT_DUMP / 0.
	routeBuf, err := sysctlRouteMIB([]int32{unix.CTL_NET, unix.AF_ROUTE, 0, unix.AF_INET, unix.NET_RT_DUMP, 0})
	if err == nil {
		off := 0
		for off+unix.SizeofRtMsghdr <= len(routeBuf) {
			hdr := (*unix.RtMsghdr)(unsafe.Pointer(&routeBuf[off]))
			msgLen := int(hdr.Msglen)
			if msgLen < unix.SizeofRtMsghdr || off+msgLen > len(routeBuf) {
				break
			}
			if hdr.Flags&darwinRTF_UP != 0 && hdr.Flags&darwinRTF_GATEWAY != 0 && hdr.Flags&darwinRTF_HOST == 0 {
				sas := parseDarwinSockaddrs(routeBuf[off+unix.SizeofRtMsghdr:off+msgLen], hdr.Addrs)
				dst, dstOK := darwinSockaddrIPv4(sas[darwinRTA_DST])
				gw, gwOK := darwinSockaddrIPv4(sas[darwinRTA_GATEWAY])
				maskSA := sas[darwinRTA_NETMASK]
				isDefault := dstOK && dst == netip.AddrFrom4([4]byte{0, 0, 0, 0}) &&
					(len(maskSA) == 0 || (len(maskSA) >= 8 && binary.BigEndian.Uint32(maskSA[4:8]) == 0))
				if isDefault && gwOK && hdr.Index > 0 {
					if _, exists := gws[int(hdr.Index)]; !exists {
						gws[int(hdr.Index)] = platformGatewayInfo{GatewayIP: gw}
					}
				}
			}
			off += msgLen
		}
	}
	if len(gws) == 0 {
		return gws
	}

	// 2. Read ARP neighbor table via NET_RT_FLAGS / RTF_LLINFO (zero Location permissions).
	arpBuf, err := sysctlRouteMIB([]int32{unix.CTL_NET, unix.AF_ROUTE, 0, unix.AF_INET, unix.NET_RT_FLAGS, darwinRTF_LLINFO})
	if err != nil {
		return gws
	}
	off := 0
	for off+unix.SizeofRtMsghdr <= len(arpBuf) {
		hdr := (*unix.RtMsghdr)(unsafe.Pointer(&arpBuf[off]))
		msgLen := int(hdr.Msglen)
		if msgLen < unix.SizeofRtMsghdr || off+msgLen > len(arpBuf) {
			break
		}
		idx := int(hdr.Index)
		if info, ok := gws[idx]; ok && info.GatewayMAC == "" {
			sas := parseDarwinSockaddrs(arpBuf[off+unix.SizeofRtMsghdr:off+msgLen], hdr.Addrs)
			if ip, ipOK := darwinSockaddrIPv4(sas[darwinRTA_DST]); ipOK && ip == info.GatewayIP {
				if mac, macOK := darwinSockaddrMAC(sas[darwinRTA_GATEWAY]); macOK {
					info.GatewayMAC = mac
					gws[idx] = info
				}
			}
		}
		off += msgLen
	}
	return gws
}
