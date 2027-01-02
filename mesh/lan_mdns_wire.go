package mesh

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

const (
	dnsTypeA    uint16 = 1
	dnsTypePTR  uint16 = 12
	dnsTypeTXT  uint16 = 16
	dnsTypeSRV  uint16 = 33
	dnsTypeANY  uint16 = 255
	dnsClassIN  uint16 = 1
	dnsFlushBit uint16 = 0x8000

	dnsFlagResponse uint16 = 0x8000
	dnsFlagAA       uint16 = 0x0400

	maxMDNSPacketBytes = 9000
	maxDNSNameJumps    = 16
	maxDNSNameBytes    = 255
)

type dnsQuestion struct {
	Name    string
	Type    uint16
	Class   uint16
	Unicast bool
}

type dnsRecord struct {
	Name     string
	Type     uint16
	Class    uint16
	TTL      uint32
	PTR      string
	TXT      []string
	SRVPort  uint16
	SRVHost  string
	A        netip.Addr
}

type dnsMessage struct {
	ID         uint16
	Flags      uint16
	Questions  []dnsQuestion
	Answers    []dnsRecord
	Additional []dnsRecord
}

func appendDNSName(dst []byte, name string) ([]byte, error) {
	trimmed := strings.TrimSuffix(name, ".")
	if trimmed == "" {
		return append(dst, 0), nil
	}
	labels := strings.Split(trimmed, ".")
	total := 1
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return nil, errors.New("invalid DNS label length")
		}
		total += 1 + len(label)
		if total > maxDNSNameBytes {
			return nil, errors.New("DNS name too long")
		}
	}
	for _, label := range labels {
		dst = append(dst, byte(len(label)))
		dst = append(dst, label...)
	}
	return append(dst, 0), nil
}

func decodeDNSName(msg []byte, offset int) (string, int, error) {
	if offset < 0 || offset >= len(msg) {
		return "", 0, errors.New("DNS name offset out of bounds")
	}
	var out strings.Builder
	cur := offset
	nextOffset := -1
	jumps := 0
	for {
		if cur >= len(msg) {
			return "", 0, errors.New("truncated DNS name")
		}
		length := int(msg[cur])
		if length == 0 {
			if nextOffset < 0 {
				nextOffset = cur + 1
			}
			break
		}
		if length&0xC0 == 0xC0 {
			if cur+1 >= len(msg) {
				return "", 0, errors.New("truncated DNS compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3FFF)
			if ptr >= len(msg) {
				return "", 0, errors.New("invalid DNS compression pointer")
			}
			if nextOffset < 0 {
				nextOffset = cur + 2
			}
			jumps++
			if jumps > maxDNSNameJumps {
				return "", 0, errors.New("DNS compression loop")
			}
			cur = ptr
			continue
		}
		if length&0xC0 != 0 {
			return "", 0, errors.New("invalid DNS label bits")
		}
		cur++
		if cur+length > len(msg) {
			return "", 0, errors.New("truncated DNS label")
		}
		if out.Len()+length+1 > maxDNSNameBytes {
			return "", 0, errors.New("decoded DNS name too long")
		}
		out.Write(msg[cur : cur+length])
		out.WriteByte('.')
		cur += length
	}
	return out.String(), nextOffset, nil
}

func appendDNSRecord(dst []byte, rec dnsRecord) ([]byte, error) {
	var err error
	dst, err = appendDNSName(dst, rec.Name)
	if err != nil {
		return nil, err
	}
	var rdata []byte
	switch rec.Type {
	case dnsTypePTR:
		rdata, err = appendDNSName(nil, rec.PTR)
		if err != nil {
			return nil, err
		}
	case dnsTypeTXT:
		if len(rec.TXT) == 0 {
			rdata = []byte{0}
		} else {
			for _, kv := range rec.TXT {
				if len(kv) > 255 {
					return nil, errors.New("TXT entry too long")
				}
				rdata = append(rdata, byte(len(kv)))
				rdata = append(rdata, kv...)
			}
		}
	case dnsTypeSRV:
		rdata = make([]byte, 6, 6+len(rec.SRVHost)+2)
		binary.BigEndian.PutUint16(rdata[0:2], 0) // priority
		binary.BigEndian.PutUint16(rdata[2:4], 0) // weight
		binary.BigEndian.PutUint16(rdata[4:6], rec.SRVPort)
		rdata, err = appendDNSName(rdata, rec.SRVHost)
		if err != nil {
			return nil, err
		}
	case dnsTypeA:
		ip := rec.A.Unmap()
		if !ip.Is4() {
			return nil, errors.New("invalid IPv4 A record")
		}
		b := ip.As4()
		rdata = b[:]
	default:
		return nil, errors.New("unsupported DNS record type")
	}
	if len(rdata) > 0xFFFF {
		return nil, errors.New("DNS rdata too large")
	}
	var hdr [10]byte
	binary.BigEndian.PutUint16(hdr[0:2], rec.Type)
	binary.BigEndian.PutUint16(hdr[2:4], rec.Class)
	binary.BigEndian.PutUint32(hdr[4:8], rec.TTL)
	binary.BigEndian.PutUint16(hdr[8:10], uint16(len(rdata)))
	dst = append(dst, hdr[:]...)
	dst = append(dst, rdata...)
	return dst, nil
}

func encodeMDNSMessage(m dnsMessage) ([]byte, error) {
	if len(m.Questions) > 0xFFFF || len(m.Answers) > 0xFFFF || len(m.Additional) > 0xFFFF {
		return nil, errors.New("DNS section overflow")
	}
	buf := make([]byte, 12, 256)
	binary.BigEndian.PutUint16(buf[0:2], m.ID)
	binary.BigEndian.PutUint16(buf[2:4], m.Flags)
	binary.BigEndian.PutUint16(buf[4:6], uint16(len(m.Questions)))
	binary.BigEndian.PutUint16(buf[6:8], uint16(len(m.Answers)))
	binary.BigEndian.PutUint16(buf[8:10], 0)
	binary.BigEndian.PutUint16(buf[10:12], uint16(len(m.Additional)))
	var err error
	for _, q := range m.Questions {
		buf, err = appendDNSName(buf, q.Name)
		if err != nil {
			return nil, err
		}
		var tail [4]byte
		binary.BigEndian.PutUint16(tail[0:2], q.Type)
		binary.BigEndian.PutUint16(tail[2:4], q.Class)
		buf = append(buf, tail[:]...)
	}
	for _, rec := range m.Answers {
		buf, err = appendDNSRecord(buf, rec)
		if err != nil {
			return nil, err
		}
	}
	for _, rec := range m.Additional {
		buf, err = appendDNSRecord(buf, rec)
		if err != nil {
			return nil, err
		}
	}
	return buf, nil
}

func decodeMDNSMessage(data []byte) (dnsMessage, error) {
	if len(data) < 12 || len(data) > maxMDNSPacketBytes {
		return dnsMessage{}, errors.New("invalid mDNS packet length")
	}
	msg := dnsMessage{
		ID:    binary.BigEndian.Uint16(data[0:2]),
		Flags: binary.BigEndian.Uint16(data[2:4]),
	}
	qCount := int(binary.BigEndian.Uint16(data[4:6]))
	anCount := int(binary.BigEndian.Uint16(data[6:8]))
	nsCount := int(binary.BigEndian.Uint16(data[8:10]))
	arCount := int(binary.BigEndian.Uint16(data[10:12]))
	if qCount > 128 || anCount+nsCount+arCount > 256 {
		return dnsMessage{}, errors.New("excessive DNS record count")
	}
	off := 12
	for i := 0; i < qCount; i++ {
		name, next, err := decodeDNSName(data, off)
		if err != nil || next+4 > len(data) {
			return dnsMessage{}, errors.New("invalid DNS question")
		}
		rawClass := binary.BigEndian.Uint16(data[next+2 : next+4])
		q := dnsQuestion{
			Name:    name,
			Type:    binary.BigEndian.Uint16(data[next : next+2]),
			Class:   rawClass & 0x7FFF,
			Unicast: rawClass&dnsFlushBit != 0,
		}
		msg.Questions = append(msg.Questions, q)
		off = next + 4
	}
	parseRR := func(count int, collect bool) ([]dnsRecord, error) {
		var out []dnsRecord
		for i := 0; i < count; i++ {
			name, next, err := decodeDNSName(data, off)
			if err != nil || next+10 > len(data) {
				return nil, errors.New("invalid DNS resource record header")
			}
			rrType := binary.BigEndian.Uint16(data[next : next+2])
			rrClass := binary.BigEndian.Uint16(data[next+2 : next+4]) & 0x7FFF
			ttl := binary.BigEndian.Uint32(data[next+4 : next+8])
			rdlen := int(binary.BigEndian.Uint16(data[next+8 : next+10]))
			rdataStart := next + 10
			rdataEnd := rdataStart + rdlen
			if rdataEnd > len(data) {
				return nil, errors.New("truncated DNS rdata")
			}
			off = rdataEnd
			if !collect {
				continue
			}
			rec := dnsRecord{Name: name, Type: rrType, Class: rrClass, TTL: ttl}
			switch rrType {
			case dnsTypePTR:
				target, _, err := decodeDNSName(data, rdataStart)
				if err != nil {
					continue
				}
				rec.PTR = target
			case dnsTypeTXT:
				p := rdataStart
				for p < rdataEnd {
					l := int(data[p])
					p++
					if p+l > rdataEnd {
						break
					}
					if l > 0 {
						rec.TXT = append(rec.TXT, string(data[p:p+l]))
					}
					p += l
				}
			case dnsTypeSRV:
				if rdlen < 7 {
					continue
				}
				rec.SRVPort = binary.BigEndian.Uint16(data[rdataStart+4 : rdataStart+6])
				host, _, err := decodeDNSName(data, rdataStart+6)
				if err != nil {
					continue
				}
				rec.SRVHost = host
			case dnsTypeA:
				if rdlen != 4 {
					continue
				}
				var b [4]byte
				copy(b[:], data[rdataStart:rdataEnd])
				rec.A = netip.AddrFrom4(b)
			default:
				continue
			}
			out = append(out, rec)
		}
		return out, nil
	}
	var err error
	msg.Answers, err = parseRR(anCount, true)
	if err != nil {
		return dnsMessage{}, err
	}
	if _, err := parseRR(nsCount, false); err != nil {
		return dnsMessage{}, err
	}
	msg.Additional, err = parseRR(arCount, true)
	if err != nil {
		return dnsMessage{}, err
	}
	return msg, nil
}

func buildMDNSAnnouncement(tag string, pairingOpen bool, iface mdnsBoundIface, ttl uint32) ([]byte, error) {
	inst := mdnsInstanceName(tag)
	fullService := inst + "." + mdnsServiceFQDN
	// Use the rotating anonymous tag as the A/SRV host label — NEVER broadcast
	// the OS hostname over mDNS!
	hostFQDN := inst + "." + mdnsDomain
	pVal := "p=0"
	if pairingOpen {
		pVal = "p=1"
	}
	return encodeMDNSMessage(dnsMessage{
		Flags: dnsFlagResponse | dnsFlagAA,
		Answers: []dnsRecord{
			{
				Name:  mdnsServiceFQDN,
				Type:  dnsTypePTR,
				Class: dnsClassIN,
				TTL:   ttl,
				PTR:   fullService,
			},
			{
				Name:    fullService,
				Type:    dnsTypeSRV,
				Class:   dnsClassIN | dnsFlushBit,
				TTL:     ttl,
				SRVPort: iface.port,
				SRVHost: hostFQDN,
			},
			{
				Name:  fullService,
				Type:  dnsTypeTXT,
				Class: dnsClassIN | dnsFlushBit,
				TTL:   ttl,
				TXT:   []string{"v=1", "t=" + tag, pVal},
			},
			{
				Name:  hostFQDN,
				Type:  dnsTypeA,
				Class: dnsClassIN | dnsFlushBit,
				TTL:   ttl,
				A:     iface.localIP,
			},
		},
	})
}

func buildMDNSQuery() ([]byte, error) {
	return encodeMDNSMessage(dnsMessage{
		Questions: []dnsQuestion{
			{
				Name:  mdnsServiceFQDN,
				Type:  dnsTypePTR,
				Class: dnsClassIN,
			},
		},
	})
}

func parseMDNSServicesFromMessage(msg dnsMessage, ifaceIndex int, subnet netip.Prefix) []mdnsDiscoveredService {
	all := make([]dnsRecord, 0, len(msg.Answers)+len(msg.Additional))
	all = append(all, msg.Answers...)
	all = append(all, msg.Additional...)

	ptrTargets := make(map[string]struct{})
	srvByName := make(map[string]dnsRecord)
	txtByName := make(map[string][]string)
	aByHost := make(map[string][]netip.Addr)
	goodbyeByTag := make(map[string]string)

	recordGoodbye := func(fullName string, txt []string) {
		var tag string
		for _, kv := range txt {
			if k, v, ok := strings.Cut(kv, "="); ok && k == "t" {
				cand := strings.ToLower(v)
				if isValidMDNSTag(cand) {
					tag = cand
					break
				}
			}
		}
		if tag == "" {
			if parsed, ok := mdnsTagFromInstanceName(fullName); ok {
				tag = parsed
			}
		}
		if tag != "" {
			instName := strings.TrimSuffix(strings.ToLower(fullName), "."+mdnsServiceFQDN)
			goodbyeByTag[tag] = instName
		}
	}

	for _, rec := range all {
		nameLower := strings.ToLower(rec.Name)
		if rec.TTL == 0 {
			switch rec.Type {
			case dnsTypePTR:
				if nameLower == mdnsServiceFQDN && rec.PTR != "" {
					recordGoodbye(rec.PTR, nil)
				}
			case dnsTypeSRV:
				if strings.HasSuffix(nameLower, "."+mdnsServiceFQDN) {
					recordGoodbye(nameLower, nil)
				}
			case dnsTypeTXT:
				if strings.HasSuffix(nameLower, "."+mdnsServiceFQDN) {
					recordGoodbye(nameLower, rec.TXT)
				}
			}
			continue
		}
		switch rec.Type {
		case dnsTypePTR:
			if nameLower == mdnsServiceFQDN && rec.PTR != "" {
				ptrTargets[strings.ToLower(rec.PTR)] = struct{}{}
			}
		case dnsTypeSRV:
			if strings.HasSuffix(nameLower, "."+mdnsServiceFQDN) && rec.SRVPort != 0 && rec.SRVHost != "" {
				srvByName[nameLower] = rec
			}
		case dnsTypeTXT:
			if strings.HasSuffix(nameLower, "."+mdnsServiceFQDN) {
				txtByName[nameLower] = rec.TXT
			}
		case dnsTypeA:
			ip := rec.A.Unmap()
			if isRFC1918IPv4(ip) && (!subnet.IsValid() || subnet.Contains(ip)) {
				aByHost[nameLower] = append(aByHost[nameLower], ip)
			}
		}
	}
	// Also consider SRV records directly even if the responder omitted PTR.
	for name := range srvByName {
		ptrTargets[name] = struct{}{}
	}

	var out []mdnsDiscoveredService
	liveTags := make(map[string]struct{})
	for fullName := range ptrTargets {
		srv, ok := srvByName[fullName]
		if !ok {
			continue
		}
		txt := txtByName[fullName]
		var version, tag string
		pairingOpen := false
		for _, kv := range txt {
			k, v, hasEq := strings.Cut(kv, "=")
			if !hasEq {
				continue
			}
			switch k {
			case "v":
				version = v
			case "t":
				tag = strings.ToLower(v)
			case "p":
				pairingOpen = v == "1"
			}
		}
		if version != "1" || !isValidMDNSTag(tag) {
			continue
		}
		ips := aByHost[strings.ToLower(srv.SRVHost)]
		if len(ips) == 0 {
			continue
		}
		addrs := make([]netip.AddrPort, 0, len(ips))
		for _, ip := range ips {
			addrs = append(addrs, netip.AddrPortFrom(ip, srv.SRVPort))
		}
		instName := strings.TrimSuffix(fullName, "."+mdnsServiceFQDN)
		liveTags[tag] = struct{}{}
		out = append(out, mdnsDiscoveredService{
			instanceName: instName,
			tag:          tag,
			pairingOpen:  pairingOpen,
			addrs:        addrs,
			ifaceIndex:   ifaceIndex,
		})
	}
	for tag, instName := range goodbyeByTag {
		if _, live := liveTags[tag]; live {
			continue
		}
		out = append(out, mdnsDiscoveredService{
			instanceName: instName,
			tag:          tag,
			goodbye:      true,
			ifaceIndex:   ifaceIndex,
		})
	}
	return out
}
