//go:build (linux && !android) || windows

package mesh

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

const mdnsPeriodicRefreshInterval = 30 * time.Second

type pureMDNSIfaceConn struct {
	iface mdnsBoundIface
	conn  *net.UDPConn
}

type pureMDNSService struct {
	mu           sync.Mutex
	closed       bool
	stopCh       chan struct{}
	tag          string
	pairingOpen  bool
	conns        []pureMDNSIfaceConn
	onDiscovered func(mdnsDiscoveredService)
	dstAddr      *net.UDPAddr
	wg           sync.WaitGroup
}

func startPlatformMDNS(cfg mdnsConfig) (mdnsService, error) {
	dst := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: mdnsPort}
	s := &pureMDNSService{
		stopCh:       make(chan struct{}),
		tag:          cfg.tag,
		pairingOpen:  cfg.pairingOpen,
		onDiscovered: cfg.onDiscovered,
		dstAddr:      dst,
	}
	var failedIfaces []string
	var lastErr error
	for _, iface := range cfg.interfaces {
		conn, err := openMDNSInterfaceSocket(iface)
		if err != nil {
			failedIfaces = append(failedIfaces, iface.ifaceName)
			lastErr = err
			continue
		}
		s.conns = append(s.conns, pureMDNSIfaceConn{iface: iface, conn: conn})
	}
	if len(s.conns) == 0 {
		if lastErr != nil {
			return nil, fmt.Errorf("no mDNS socket could be opened on trusted interfaces: %w", lastErr)
		}
		return nil, net.InvalidAddrError("no mDNS socket could be opened on trusted interfaces")
	}
	if len(failedIfaces) > 0 && cfg.onDiagnostic != nil {
		cfg.onDiagnostic("mDNS discovery unavailable on interface(s): " + strings.Join(failedIfaces, ", "))
	}
	for _, ic := range s.conns {
		ic := ic
		s.wg.Add(1)
		go s.readLoop(ic)
	}
	s.announceAll(mdnsDefaultTTL)
	s.BrowseNow()
	s.wg.Add(1)
	go s.refreshLoop()
	return s, nil
}

// refreshLoop sends RFC 6762 startup retries (1 s, 3 s) so a dropped multicast
// packet recovers immediately, then re-announces and re-queries every 30 s to
// keep LAN peer lifetimes fresh and catch newly arrived peers.
func (s *pureMDNSService) refreshLoop() {
	defer s.wg.Done()
	for _, delay := range []time.Duration{time.Second, 2 * time.Second} {
		timer := time.NewTimer(delay)
		select {
		case <-s.stopCh:
			timer.Stop()
			return
		case <-timer.C:
		}
		s.announceAll(mdnsDefaultTTL)
		s.BrowseNow()
	}
	ticker := time.NewTicker(mdnsPeriodicRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.announceAll(mdnsDefaultTTL)
			s.BrowseNow()
		}
	}
}

func (s *pureMDNSService) readLoop(ic pureMDNSIfaceConn) {
	defer s.wg.Done()
	buf := make([]byte, maxMDNSPacketBytes)
	oob := make([]byte, 256)
	var lastReply time.Time
	for {
		n, src, ok, err := readMDNSPacket(ic.conn, buf, oob, ic.iface.ifaceIndex, ic.iface.subnet)
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return
			}
			// Ignore transient/oversized UDP datagram errors (e.g. WSAEMSGSIZE
			// on Windows for >9000-byte packets), with a brief cancellable
			// backoff so a persistent interface error cannot busy-spin a core.
			timer := time.NewTimer(50 * time.Millisecond)
			select {
			case <-s.stopCh:
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		if !ok || n < 12 {
			continue
		}
		msg, err := decodeMDNSMessage(buf[:n])
		if err != nil {
			continue
		}
		isResponse := msg.Flags&dnsFlagResponse != 0
		if !isResponse {
			// Respond to queries asking for _noli-mesh._tcp.local. or our current instance.
			s.mu.Lock()
			tag := s.tag
			pairingOpen := s.pairingOpen
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return
			}
			selfInst := strings.ToLower(mdnsInstanceName(tag) + "." + mdnsServiceFQDN)
			selfHost := strings.ToLower(mdnsInstanceName(tag) + "." + mdnsDomain)
			matched := false
			unicast := false
			for _, q := range msg.Questions {
				qn := strings.ToLower(q.Name)
				if qn == mdnsServiceFQDN || qn == selfInst || qn == selfHost {
					matched = true
					if q.Unicast {
						unicast = true
					}
					break
				}
			}
			if matched && time.Since(lastReply) >= 250*time.Millisecond {
				lastReply = time.Now()
				pkt, encErr := buildMDNSAnnouncement(tag, pairingOpen, ic.iface, mdnsDefaultTTL)
				if encErr == nil {
					target := s.dstAddr
					if unicast && src != nil {
						target = src
					}
					_, _ = ic.conn.WriteToUDP(pkt, target)
				}
			}
			continue
		}
		services := parseMDNSServicesFromMessage(msg, ic.iface.ifaceIndex, ic.iface.subnet)
		if len(services) == 0 || s.onDiscovered == nil {
			continue
		}
		s.mu.Lock()
		selfTag := s.tag
		s.mu.Unlock()
		for _, svc := range services {
			if svc.tag == selfTag {
				continue
			}
			s.onDiscovered(svc)
		}
	}
}

func (s *pureMDNSService) announceAll(ttl uint32) {
	s.mu.Lock()
	tag := s.tag
	pairingOpen := s.pairingOpen
	conns := s.conns
	s.mu.Unlock()
	for _, ic := range conns {
		pkt, err := buildMDNSAnnouncement(tag, pairingOpen, ic.iface, ttl)
		if err != nil {
			continue
		}
		_, _ = ic.conn.WriteToUDP(pkt, s.dstAddr)
	}
}

func (s *pureMDNSService) Update(tag string, pairingOpen bool) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	oldTag := s.tag
	conns := s.conns
	s.tag = tag
	s.pairingOpen = pairingOpen
	s.mu.Unlock()
	// Send goodbye (TTL=0) for old tag on daily rollover before advertising new tag.
	if oldTag != "" && oldTag != tag {
		for _, ic := range conns {
			if pkt, err := buildMDNSAnnouncement(oldTag, false, ic.iface, 0); err == nil {
				_, _ = ic.conn.WriteToUDP(pkt, s.dstAddr)
			}
		}
	}
	s.announceAll(mdnsDefaultTTL)
}

func (s *pureMDNSService) BrowseNow() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	conns := s.conns
	s.mu.Unlock()
	pkt, err := buildMDNSQuery()
	if err != nil {
		return
	}
	for _, ic := range conns {
		_, _ = ic.conn.WriteToUDP(pkt, s.dstAddr)
	}
}

func (s *pureMDNSService) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.stopCh)
	tag := s.tag
	conns := s.conns
	s.mu.Unlock()
	// Send RFC 6762 goodbye packets (TTL=0) before closing sockets.
	for _, ic := range conns {
		if pkt, err := buildMDNSAnnouncement(tag, false, ic.iface, 0); err == nil {
			_, _ = ic.conn.WriteToUDP(pkt, s.dstAddr)
		}
		_ = ic.conn.Close()
	}
	s.wg.Wait()
	return nil
}
