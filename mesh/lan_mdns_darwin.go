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

extern void noliMDNSBrowseCB(uint32_t ifIndex, int isAdd, char *serviceName, char *regType, char *replyDomain, uintptr_t ctx);
extern void noliMDNSResolveCB(uint32_t ifIndex, char *hosttarget, uint16_t port, uint16_t txtLen, unsigned char *txtRecord, uintptr_t ctx);
extern void noliMDNSAddrCB(uint32_t ifIndex, int moreComing, uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3, uintptr_t ctx);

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
	if (errorCode != kDNSServiceErr_NoError || serviceName == NULL || regtype == NULL || replyDomain == NULL) {
		return;
	}
	int isAdd = (flags & kDNSServiceFlagsAdd) ? 1 : 0;
	noliMDNSBrowseCB(interfaceIndex, isAdd, (char *)serviceName, (char *)regtype, (char *)replyDomain, (uintptr_t)context);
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
	if (errorCode != kDNSServiceErr_NoError) {
		return;
	}
	noliMDNSResolveCB(interfaceIndex, (char *)hosttarget, ntohs(port), txtLen, (unsigned char *)txtRecord, (uintptr_t)context);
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
	if (errorCode != kDNSServiceErr_NoError || !(flags & kDNSServiceFlagsAdd) || address == NULL) {
		return;
	}
	int moreComing = (flags & kDNSServiceFlagsMoreComing) ? 1 : 0;
	if (address->sa_family == AF_INET) {
		const struct sockaddr_in *sin = (const struct sockaddr_in *)address;
		const uint8_t *bytes = (const uint8_t *)&sin->sin_addr.s_addr;
		noliMDNSAddrCB(interfaceIndex, moreComing, bytes[0], bytes[1], bytes[2], bytes[3], (uintptr_t)context);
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
	uintptr_t ctx
) {
	return DNSServiceBrowse(
		sdRef,
		0,
		interfaceIndex,
		regtype,
		"local.",
		cBrowseReply,
		(void *)ctx
	);
}

static DNSServiceErrorType noliResolveService(
	DNSServiceRef *sdRef,
	uint32_t interfaceIndex,
	const char *name,
	const char *regtype,
	const char *domain,
	uintptr_t ctx
) {
	return DNSServiceResolve(
		sdRef,
		0,
		interfaceIndex,
		name,
		regtype,
		domain,
		cResolveReply,
		(void *)ctx
	);
}

static DNSServiceErrorType noliGetAddrInfo(
	DNSServiceRef *sdRef,
	uint32_t interfaceIndex,
	const char *hostname,
	uintptr_t ctx
) {
	return DNSServiceGetAddrInfo(
		sdRef,
		0,
		interfaceIndex,
		kDNSServiceProtocol_IPv4,
		hostname,
		cAddrReply,
		(void *)ctx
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
	"runtime/cgo"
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

type darwinMDNSService struct {
	mu           sync.Mutex
	closed       bool
	stopCh       chan struct{}
	tag          string
	pairingOpen  bool
	interfaces   []mdnsBoundIface
	subnetsByIf  map[int]netip.Prefix
	regRefs      []C.DNSServiceRef
	browseRefs   []C.DNSServiceRef
	known        map[darwinBrowseKey]struct{}
	resolving    map[darwinBrowseKey]struct{}
	resolveSem   chan struct{}
	handle       cgo.Handle
	onDiscovered func(mdnsDiscoveredService)
	wg           sync.WaitGroup
}

type darwinResolveResult struct {
	host        string
	port        uint16
	tag         string
	pairingOpen bool
	valid       bool
}

type darwinAddrResult struct {
	addrs      []netip.Addr
	moreComing bool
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
	s.handle = cgo.NewHandle(s)
	s.registerAllLocked()
	cRegType := C.CString(mdnsServiceType)
	defer C.free(unsafe.Pointer(cRegType))
	for _, iface := range cfg.interfaces {
		var ref C.DNSServiceRef
		if C.noliBrowseService(&ref, C.uint32_t(iface.ifaceIndex), cRegType, C.uintptr_t(s.handle)) == C.kDNSServiceErr_NoError {
			s.browseRefs = append(s.browseRefs, ref)
			s.wg.Add(1)
			go s.pumpServiceRef(ref)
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

func (s *darwinMDNSService) pumpServiceRef(ref C.DNSServiceRef) {
	defer s.wg.Done()
	fd := C.DNSServiceRefSockFD(ref)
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
			if C.DNSServiceProcessResult(ref) != C.kDNSServiceErr_NoError {
				return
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

//export noliMDNSBrowseCB
func noliMDNSBrowseCB(ifIndex C.uint32_t, isAdd C.int, serviceName *C.char, regType *C.char, replyDomain *C.char, ctx C.uintptr_t) {
	s, ok := cgo.Handle(ctx).Value().(*darwinMDNSService)
	if !ok || s == nil {
		return
	}
	name := C.GoString(serviceName)
	tag, validTag := mdnsTagFromInstanceName(name)
	if !validTag {
		return
	}
	reg := C.GoString(regType)
	dom := C.GoString(replyDomain)
	idx := int(ifIndex)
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
	if isAdd == 0 {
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
	res := &darwinResolveResult{}
	resHandle := cgo.NewHandle(res)
	defer resHandle.Delete()

	cName := C.CString(name)
	cReg := C.CString(regType)
	cDom := C.CString(domain)
	defer C.free(unsafe.Pointer(cName))
	defer C.free(unsafe.Pointer(cReg))
	defer C.free(unsafe.Pointer(cDom))

	var ref C.DNSServiceRef
	if C.noliResolveService(&ref, C.uint32_t(ifIndex), cName, cReg, cDom, C.uintptr_t(resHandle)) != C.kDNSServiceErr_NoError {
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
	if C.DNSServiceProcessResult(ref) != C.kDNSServiceErr_NoError || !res.valid || res.host == "" || res.port == 0 {
		return
	}

	s.mu.Lock()
	if s.closed || res.tag == s.tag {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	addrRes := &darwinAddrResult{}
	addrHandle := cgo.NewHandle(addrRes)
	defer addrHandle.Delete()
	cHost := C.CString(res.host)
	defer C.free(unsafe.Pointer(cHost))

	var addrRef C.DNSServiceRef
	if C.noliGetAddrInfo(&addrRef, C.uint32_t(ifIndex), cHost, C.uintptr_t(addrHandle)) != C.kDNSServiceErr_NoError {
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
		addrRes.moreComing = false
		if C.DNSServiceProcessResult(addrRef) != C.kDNSServiceErr_NoError {
			break
		}
		if !addrRes.moreComing || !s.pollUntilReady(addrFD, 150) {
			break
		}
	}
	var addrs []netip.AddrPort
	for _, ip := range addrRes.addrs {
		if isRFC1918IPv4(ip) && subnet.Contains(ip) {
			addrs = append(addrs, netip.AddrPortFrom(ip, res.port))
		}
	}
	if len(addrs) == 0 || s.onDiscovered == nil {
		return
	}
	s.onDiscovered(mdnsDiscoveredService{
		instanceName: name,
		tag:          res.tag,
		pairingOpen:  res.pairingOpen,
		addrs:        addrs,
		ifaceIndex:   ifIndex,
	})
}

//export noliMDNSResolveCB
func noliMDNSResolveCB(ifIndex C.uint32_t, hosttarget *C.char, port C.uint16_t, txtLen C.uint16_t, txtRecord *C.uchar, ctx C.uintptr_t) {
	res, ok := cgo.Handle(ctx).Value().(*darwinResolveResult)
	if !ok || res == nil {
		return
	}
	raw := C.GoBytes(unsafe.Pointer(txtRecord), C.int(txtLen))
	tag, pairingOpen, valid := parseTXTRecordBytes(raw)
	res.host = C.GoString(hosttarget)
	res.port = uint16(port)
	res.tag = tag
	res.pairingOpen = pairingOpen
	res.valid = valid
}

//export noliMDNSAddrCB
func noliMDNSAddrCB(ifIndex C.uint32_t, moreComing C.int, b0, b1, b2, b3 C.uint8_t, ctx C.uintptr_t) {
	res, ok := cgo.Handle(ctx).Value().(*darwinAddrResult)
	if !ok || res == nil {
		return
	}
	res.moreComing = moreComing != 0
	res.addrs = append(res.addrs, netip.AddrFrom4([4]byte{byte(b0), byte(b1), byte(b2), byte(b3)}))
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
	for _, ref := range browseRefs {
		C.DNSServiceRefDeallocate(ref)
	}
	s.handle.Delete()
	return nil
}
