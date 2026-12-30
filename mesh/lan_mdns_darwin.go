//go:build darwin && !ios && cgo

package mesh

/*
#include <dns_sd.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <arpa/inet.h>

#define NOLI_BROWSE_BATCH_CAP 32
#define NOLI_ADDR_BATCH_CAP   16
#define NOLI_STR_CAP          256
#define NOLI_TXT_CAP          512

typedef struct {
	uint32_t ifIndex;
	int isAdd;
	char serviceName[NOLI_STR_CAP];
	char regType[NOLI_STR_CAP];
	char replyDomain[NOLI_STR_CAP];
} noliBrowseEvent;

typedef struct {
	int count;
	noliBrowseEvent events[NOLI_BROWSE_BATCH_CAP];
} noliBrowseBatch;

typedef struct {
	int valid;
	uint16_t port;
	uint16_t txtLen;
	char hosttarget[NOLI_STR_CAP];
	unsigned char txtRecord[NOLI_TXT_CAP];
} noliResolveOut;

typedef struct {
	int count;
	int moreComing;
	uint8_t addrs[NOLI_ADDR_BATCH_CAP][4];
} noliAddrOut;

static void copyCStr(char *dst, size_t dstCap, const char *src) {
	if (dstCap == 0) {
		return;
	}
	if (src == NULL) {
		dst[0] = '\0';
		return;
	}
	size_t n = strnlen(src, dstCap - 1);
	memcpy(dst, src, n);
	dst[n] = '\0';
}

static void DNSSD_API cBrowseReply(
	DNSServiceRef sdRef,
	DNSServiceFlags flags,
	uint32_t interfaceIndex,
	DNSServiceErrorType errorCode,
	const char *serviceName,
	const char *regtype,
	const char *replyDomain,
	void *context
) {
	if (errorCode != kDNSServiceErr_NoError || serviceName == NULL || regtype == NULL || replyDomain == NULL || context == NULL) {
		return;
	}
	noliBrowseBatch *batch = (noliBrowseBatch *)context;
	if (batch->count >= NOLI_BROWSE_BATCH_CAP) {
		return;
	}
	noliBrowseEvent *ev = &batch->events[batch->count++];
	ev->ifIndex = interfaceIndex;
	ev->isAdd = (flags & kDNSServiceFlagsAdd) ? 1 : 0;
	copyCStr(ev->serviceName, NOLI_STR_CAP, serviceName);
	copyCStr(ev->regType, NOLI_STR_CAP, regtype);
	copyCStr(ev->replyDomain, NOLI_STR_CAP, replyDomain);
}

static void DNSSD_API cResolveReply(
	DNSServiceRef sdRef,
	DNSServiceFlags flags,
	uint32_t interfaceIndex,
	DNSServiceErrorType errorCode,
	const char *fullname,
	const char *hosttarget,
	uint16_t port,
	uint16_t txtLen,
	const unsigned char *txtRecord,
	void *context
) {
	if (errorCode != kDNSServiceErr_NoError || context == NULL) {
		return;
	}
	noliResolveOut *out = (noliResolveOut *)context;
	out->valid = 1;
	out->port = ntohs(port);
	copyCStr(out->hosttarget, NOLI_STR_CAP, hosttarget);
	uint16_t copyLen = txtLen;
	if (copyLen > NOLI_TXT_CAP) {
		copyLen = NOLI_TXT_CAP;
	}
	out->txtLen = copyLen;
	if (copyLen > 0 && txtRecord != NULL) {
		memcpy(out->txtRecord, txtRecord, copyLen);
	}
}

static void DNSSD_API cAddrReply(
	DNSServiceRef sdRef,
	DNSServiceFlags flags,
	uint32_t interfaceIndex,
	DNSServiceErrorType errorCode,
	const char *hostname,
	const struct sockaddr *address,
	uint32_t ttl,
	void *context
) {
	if (errorCode != kDNSServiceErr_NoError || !(flags & kDNSServiceFlagsAdd) || address == NULL || context == NULL) {
		return;
	}
	noliAddrOut *out = (noliAddrOut *)context;
	out->moreComing = (flags & kDNSServiceFlagsMoreComing) ? 1 : 0;
	if (address->sa_family == AF_INET && out->count < NOLI_ADDR_BATCH_CAP) {
		const struct sockaddr_in *sin = (const struct sockaddr_in *)address;
		const uint8_t *bytes = (const uint8_t *)&sin->sin_addr.s_addr;
		memcpy(out->addrs[out->count], bytes, 4);
		out->count++;
	}
}

static DNSServiceErrorType noliRegisterService(
	DNSServiceRef *sdRef,
	uint32_t interfaceIndex,
	const char *name,
	const char *regtype,
	uint16_t portHostOrder,
	uint16_t txtLen,
	const void *txtRecord
) {
	return DNSServiceRegister(
		sdRef,
		0,
		interfaceIndex,
		name,
		regtype,
		"local.",
		NULL,
		htons(portHostOrder),
		txtLen,
		txtRecord,
		NULL,
		NULL
	);
}

static DNSServiceErrorType noliBrowseService(
	DNSServiceRef *sdRef,
	uint32_t interfaceIndex,
	const char *regtype,
	noliBrowseBatch *batch
) {
	return DNSServiceBrowse(
		sdRef,
		0,
		interfaceIndex,
		regtype,
		"local.",
		cBrowseReply,
		(void *)batch
	);
}

static DNSServiceErrorType noliResolveService(
	DNSServiceRef *sdRef,
	uint32_t interfaceIndex,
	const char *name,
	const char *regtype,
	const char *domain,
	noliResolveOut *out
) {
	return DNSServiceResolve(
		sdRef,
		0,
		interfaceIndex,
		name,
		regtype,
		domain,
		cResolveReply,
		(void *)out
	);
}

static DNSServiceErrorType noliGetAddrInfo(
	DNSServiceRef *sdRef,
	uint32_t interfaceIndex,
	const char *hostname,
	noliAddrOut *out
) {
	return DNSServiceGetAddrInfo(
		sdRef,
		0,
		interfaceIndex,
		kDNSServiceProtocol_IPv4,
		hostname,
		cAddrReply,
		(void *)out
	);
}

// noliPollFD retries poll(2) on EINTR (Go's runtime continuously delivers
// SIGURG for async goroutine preemption, and Darwin poll is not SA_RESTART'd).
static int noliPollFD(int fd, int timeoutMs) {
	struct timespec start;
	clock_gettime(CLOCK_MONOTONIC, &start);
	int remaining = timeoutMs;
	for (;;) {
		struct pollfd pfd;
		pfd.fd = fd;
		pfd.events = POLLIN;
		pfd.revents = 0;
		int rc = poll(&pfd, 1, remaining);
		if (rc >= 0 || errno != EINTR) {
			return rc;
		}
		if (timeoutMs >= 0) {
			struct timespec now;
			clock_gettime(CLOCK_MONOTONIC, &now);
			int64_t elapsedMs = (int64_t)(now.tv_sec - start.tv_sec) * 1000 +
				(int64_t)(now.tv_nsec - start.tv_nsec) / 1000000;
			remaining = timeoutMs - (int)elapsedMs;
			if (remaining <= 0) {
				return 0;
			}
		}
	}
}
*/
import "C"

import (
	"net/netip"
	"strings"
	"sync"
	"time"
	"unsafe"
)

const (
	darwinMaxConcurrentResolves = 8
	darwinMaxKnownServices      = 256
	darwinRefreshInterval       = 30 * time.Second
)

type darwinBrowseKey struct {
	ifIndex int
	name    string
	regType string
	domain  string
}

type darwinBrowseHandle struct {
	ref   C.DNSServiceRef
	batch *C.noliBrowseBatch
}

type darwinMDNSService struct {
	mu           sync.Mutex
	closed       bool
	stopCh       chan struct{}
	tag          string
	pairingOpen  bool
	interfaces   []mdnsBoundIface
	subnetsByIf  map[int]netip.Prefix
	regRefs      []C.DNSServiceRef
	browseRefs   []darwinBrowseHandle
	known        map[darwinBrowseKey]struct{}
	resolving    map[darwinBrowseKey]struct{}
	resolveSem   chan struct{}
	onDiscovered func(mdnsDiscoveredService)
	wg           sync.WaitGroup
}

func encodeTXTRecord(tag string, pairingOpen bool) []byte {
	pVal := "p=0"
	if pairingOpen {
		pVal = "p=1"
	}
	entries := []string{"v=1", "t=" + tag, pVal}
	var out []byte
	for _, e := range entries {
		out = append(out, byte(len(e)))
		out = append(out, e...)
	}
	return out
}

func parseTXTRecordBytes(raw []byte) (tag string, pairingOpen bool, ok bool) {
	var version string
	p := 0
	for p < len(raw) {
		l := int(raw[p])
		p++
		if p+l > len(raw) {
			break
		}
		kv := string(raw[p : p+l])
		p += l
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
	return tag, pairingOpen, version == "1" && isValidMDNSTag(tag)
}

func startPlatformMDNS(cfg mdnsConfig) (mdnsService, error) {
	s := &darwinMDNSService{
		stopCh:       make(chan struct{}),
		tag:          cfg.tag,
		pairingOpen:  cfg.pairingOpen,
		interfaces:   cfg.interfaces,
		subnetsByIf:  make(map[int]netip.Prefix, len(cfg.interfaces)),
		known:        make(map[darwinBrowseKey]struct{}),
		resolving:    make(map[darwinBrowseKey]struct{}),
		resolveSem:   make(chan struct{}, darwinMaxConcurrentResolves),
		onDiscovered: cfg.onDiscovered,
	}
	for _, iface := range cfg.interfaces {
		s.subnetsByIf[iface.ifaceIndex] = iface.subnet
	}
	s.registerAllLocked()
	cRegType := C.CString(mdnsServiceType)
	defer C.free(unsafe.Pointer(cRegType))
	for _, iface := range cfg.interfaces {
		batch := (*C.noliBrowseBatch)(C.calloc(1, C.sizeof_noliBrowseBatch))
		if batch == nil {
			continue
		}
		var ref C.DNSServiceRef
		if C.noliBrowseService(&ref, C.uint32_t(iface.ifaceIndex), cRegType, batch) == C.kDNSServiceErr_NoError {
			h := darwinBrowseHandle{ref: ref, batch: batch}
			s.browseRefs = append(s.browseRefs, h)
			s.wg.Add(1)
			go s.pumpServiceRef(h)
		} else {
			C.free(unsafe.Pointer(batch))
		}
	}
	s.wg.Add(1)
	go s.refreshLoop()
	return s, nil
}

// refreshLoop periodically re-resolves known Bonjour services every 30 s so
// healthy peers stay well inside the 90 s lanPeerTTL window and TXT updates
// (such as p=0 -> p=1) or new IPv4 A records are detected automatically.
func (s *darwinMDNSService) refreshLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(darwinRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.BrowseNow()
		}
	}
}

func (s *darwinMDNSService) registerAllLocked() {
	for _, ref := range s.regRefs {
		C.DNSServiceRefDeallocate(ref)
	}
	s.regRefs = nil
	cName := C.CString(mdnsInstanceName(s.tag))
	cRegType := C.CString(mdnsServiceType)
	defer C.free(unsafe.Pointer(cName))
	defer C.free(unsafe.Pointer(cRegType))
	txt := encodeTXTRecord(s.tag, s.pairingOpen)
	var txtPtr unsafe.Pointer
	if len(txt) > 0 {
		txtPtr = unsafe.Pointer(&txt[0])
	}
	for _, iface := range s.interfaces {
		var ref C.DNSServiceRef
		if C.noliRegisterService(&ref, C.uint32_t(iface.ifaceIndex), cName, cRegType, C.uint16_t(iface.port), C.uint16_t(len(txt)), txtPtr) == C.kDNSServiceErr_NoError {
			s.regRefs = append(s.regRefs, ref)
		}
	}
}

func (s *darwinMDNSService) pumpServiceRef(h darwinBrowseHandle) {
	defer s.wg.Done()
	fd := C.DNSServiceRefSockFD(h.ref)
	if fd < 0 {
		return
	}
	for {
		select {
		case <-s.stopCh:
			return
		default:
		}
		ready := C.noliPollFD(fd, 150)
		if ready > 0 {
			h.batch.count = 0
			if C.DNSServiceProcessResult(h.ref) != C.kDNSServiceErr_NoError {
				return
			}
			n := int(h.batch.count)
			for i := 0; i < n && i < C.NOLI_BROWSE_BATCH_CAP; i++ {
				ev := &h.batch.events[i]
				s.handleBrowseEvent(
					int(ev.ifIndex),
					ev.isAdd != 0,
					C.GoString(&ev.serviceName[0]),
					C.GoString(&ev.regType[0]),
					C.GoString(&ev.replyDomain[0]),
				)
			}
		} else if ready < 0 {
			return
		}
	}
}

func (s *darwinMDNSService) scheduleResolveLocked(key darwinBrowseKey, subnet netip.Prefix) {
	if s.closed {
		return
	}
	if _, active := s.resolving[key]; active {
		return
	}
	if len(s.resolving) >= darwinMaxKnownServices {
		return
	}
	s.resolving[key] = struct{}{}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			s.mu.Lock()
			delete(s.resolving, key)
			s.mu.Unlock()
		}()
		select {
		case s.resolveSem <- struct{}{}:
			defer func() { <-s.resolveSem }()
		case <-s.stopCh:
			return
		}
		s.resolveOne(key.ifIndex, subnet, key.name, key.regType, key.domain)
	}()
}

func (s *darwinMDNSService) handleBrowseEvent(idx int, isAdd bool, name, reg, dom string) {
	tag, validTag := mdnsTagFromInstanceName(name)
	if !validTag {
		return
	}
	key := darwinBrowseKey{ifIndex: idx, name: name, regType: reg, domain: dom}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	selfName := mdnsInstanceName(s.tag)
	subnet, trusted := s.subnetsByIf[idx]
	if !trusted || strings.EqualFold(name, selfName) {
		s.mu.Unlock()
		return
	}
	if !isAdd {
		delete(s.known, key)
		cb := s.onDiscovered
		s.mu.Unlock()
		if cb != nil {
			cb(mdnsDiscoveredService{
				instanceName: name,
				tag:          tag,
				goodbye:      true,
				ifaceIndex:   idx,
			})
		}
		return
	}
	if _, already := s.known[key]; !already {
		if len(s.known) >= darwinMaxKnownServices {
			s.mu.Unlock()
			return
		}
		s.known[key] = struct{}{}
	}
	s.scheduleResolveLocked(key, subnet)
	s.mu.Unlock()
}

func (s *darwinMDNSService) pollUntilReady(fd C.int, totalMs int) bool {
	const stepMs = 150
	for elapsed := 0; elapsed < totalMs; elapsed += stepMs {
		select {
		case <-s.stopCh:
			return false
		default:
		}
		ready := C.noliPollFD(fd, stepMs)
		if ready > 0 {
			return true
		}
		if ready < 0 {
			return false
		}
	}
	return false
}

func (s *darwinMDNSService) resolveOne(ifIndex int, subnet netip.Prefix, name, regType, domain string) {
	resOut := (*C.noliResolveOut)(C.calloc(1, C.sizeof_noliResolveOut))
	if resOut == nil {
		return
	}
	defer C.free(unsafe.Pointer(resOut))

	cName := C.CString(name)
	cReg := C.CString(regType)
	cDom := C.CString(domain)
	defer C.free(unsafe.Pointer(cName))
	defer C.free(unsafe.Pointer(cReg))
	defer C.free(unsafe.Pointer(cDom))

	var ref C.DNSServiceRef
	if C.noliResolveService(&ref, C.uint32_t(ifIndex), cName, cReg, cDom, resOut) != C.kDNSServiceErr_NoError {
		return
	}
	defer C.DNSServiceRefDeallocate(ref)
	fd := C.DNSServiceRefSockFD(ref)
	if fd < 0 {
		return
	}
	if !s.pollUntilReady(fd, 1500) {
		return
	}
	if C.DNSServiceProcessResult(ref) != C.kDNSServiceErr_NoError || resOut.valid == 0 {
		return
	}
	host := C.GoString(&resOut.hosttarget[0])
	port := uint16(resOut.port)
	rawTXT := C.GoBytes(unsafe.Pointer(&resOut.txtRecord[0]), C.int(resOut.txtLen))
	tag, pairingOpen, validTXT := parseTXTRecordBytes(rawTXT)
	if !validTXT || host == "" || port == 0 {
		return
	}

	s.mu.Lock()
	if s.closed || tag == s.tag {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	addrOut := (*C.noliAddrOut)(C.calloc(1, C.sizeof_noliAddrOut))
	if addrOut == nil {
		return
	}
	defer C.free(unsafe.Pointer(addrOut))

	cHost := C.CString(host)
	defer C.free(unsafe.Pointer(cHost))

	var addrRef C.DNSServiceRef
	if C.noliGetAddrInfo(&addrRef, C.uint32_t(ifIndex), cHost, addrOut) != C.kDNSServiceErr_NoError {
		return
	}
	defer C.DNSServiceRefDeallocate(addrRef)
	addrFD := C.DNSServiceRefSockFD(addrRef)
	if addrFD < 0 {
		return
	}
	if !s.pollUntilReady(addrFD, 1500) {
		return
	}
	for i := 0; i < 16; i++ {
		addrOut.moreComing = 0
		if C.DNSServiceProcessResult(addrRef) != C.kDNSServiceErr_NoError {
			break
		}
		if addrOut.moreComing == 0 || !s.pollUntilReady(addrFD, 150) {
			break
		}
	}
	var addrs []netip.AddrPort
	nAddrs := int(addrOut.count)
	for i := 0; i < nAddrs && i < C.NOLI_ADDR_BATCH_CAP; i++ {
		b := addrOut.addrs[i]
		ip := netip.AddrFrom4([4]byte{byte(b[0]), byte(b[1]), byte(b[2]), byte(b[3])})
		if isRFC1918IPv4(ip) && subnet.Contains(ip) {
			addrs = append(addrs, netip.AddrPortFrom(ip, port))
		}
	}
	if len(addrs) == 0 || s.onDiscovered == nil {
		return
	}
	s.onDiscovered(mdnsDiscoveredService{
		instanceName: name,
		tag:          tag,
		pairingOpen:  pairingOpen,
		addrs:        addrs,
		ifaceIndex:   ifIndex,
	})
}

func (s *darwinMDNSService) Update(tag string, pairingOpen bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.tag = tag
	s.pairingOpen = pairingOpen
	s.registerAllLocked()
}

// BrowseNow re-resolves every currently known service instance so TXT record
// updates (such as a Linux/Windows host opening its p=0 -> p=1 pairing window)
// and updated IPv4 A records are discovered immediately.
func (s *darwinMDNSService) BrowseNow() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	for key := range s.known {
		if subnet, ok := s.subnetsByIf[key.ifIndex]; ok {
			s.scheduleResolveLocked(key, subnet)
		}
	}
}

func (s *darwinMDNSService) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.stopCh)
	regRefs := s.regRefs
	browseRefs := s.browseRefs
	s.regRefs = nil
	s.browseRefs = nil
	s.mu.Unlock()

	s.wg.Wait()
	for _, ref := range regRefs {
		C.DNSServiceRefDeallocate(ref)
	}
	for _, h := range browseRefs {
		C.DNSServiceRefDeallocate(h.ref)
		C.free(unsafe.Pointer(h.batch))
	}
	return nil
}
