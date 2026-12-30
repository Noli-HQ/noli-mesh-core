package mesh

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	mdnsServiceType    = "_noli-mesh._tcp"
	mdnsServiceFQDN    = "_noli-mesh._tcp.local."
	mdnsDomain         = "local."
	mdnsMulticastIPv4  = "224.0.0.251"
	mdnsPort           = 5353
	mdnsTagHexLen      = 16
	mdnsDefaultTTL     = 120
)

// mdnsTagForDay computes the rotating daily 64-bit HMAC-SHA256 mDNS discovery
// tag for instanceIDHex on UTC day = unixSeconds / 86400.
func mdnsTagForDay(instanceIDHex string, day int64) string {
	keyBytes, err := hex.DecodeString(instanceIDHex)
	if err != nil || len(keyBytes) == 0 {
		keyBytes = []byte(instanceIDHex)
	}
	mac := hmac.New(sha256.New, keyBytes)
	mac.Write([]byte("noli-mdns-v2/"))
	mac.Write([]byte(strconv.FormatInt(day, 10)))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:8])
}

func mdnsCurrentTag(instanceIDHex string, now time.Time) string {
	return mdnsTagForDay(instanceIDHex, now.UTC().Unix()/86400)
}

func mdnsInstanceName(tag string) string {
	return "noli-" + tag
}

func mdnsTagFromInstanceName(name string) (string, bool) {
	lower := strings.ToLower(strings.TrimSpace(name))
	lower = strings.TrimSuffix(lower, "."+mdnsServiceFQDN)
	if !strings.HasPrefix(lower, "noli-") {
		return "", false
	}
	tag := strings.TrimPrefix(lower, "noli-")
	if !isValidMDNSTag(tag) {
		return "", false
	}
	return tag, true
}

func isValidMDNSTag(tag string) bool {
	if len(tag) != mdnsTagHexLen {
		return false
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// mdnsMatchesInstance reports whether tag matches instanceIDHex for UTC day,
// day-1, or day+1 (a 48-hour clock-skew window).
func mdnsMatchesInstance(tag, instanceIDHex string, now time.Time) bool {
	if !isValidMDNSTag(tag) || instanceIDHex == "" {
		return false
	}
	day := now.UTC().Unix() / 86400
	for _, d := range [3]int64{day, day - 1, day + 1} {
		expected := mdnsTagForDay(instanceIDHex, d)
		if hmac.Equal([]byte(tag), []byte(expected)) {
			return true
		}
	}
	return false
}

// mdnsMatchPairedInstance finds the paired outgoing server whose rotating daily
// mDNS tag matches tag within the day±1 clock-skew window.
func mdnsMatchPairedInstance(tag string, outgoing map[string]outgoingGrant, now time.Time) (string, bool) {
	if !isValidMDNSTag(tag) || len(outgoing) == 0 {
		return "", false
	}
	day := now.UTC().Unix() / 86400
	for _, d := range [3]int64{day, day - 1, day + 1} {
		for instID := range outgoing {
			expected := mdnsTagForDay(instID, d)
			if hmac.Equal([]byte(tag), []byte(expected)) {
				return instID, true
			}
		}
	}
	return "", false
}

// durationUntilNextUTCMidnight returns the time remaining until the next UTC
// day rollover (clamped to >= 1 s to avoid tight timer loops).
func durationUntilNextUTCMidnight(now time.Time) time.Duration {
	u := now.UTC()
	nextDay := time.Date(u.Year(), u.Month(), u.Day()+1, 0, 0, 0, 0, time.UTC)
	d := nextDay.Sub(u)
	if d < time.Second {
		return time.Second
	}
	return d
}

type mdnsBoundIface struct {
	ifaceIndex int
	ifaceName  string
	localIP    netip.Addr
	subnet     netip.Prefix
	port       uint16
}

type mdnsDiscoveredService struct {
	instanceName string
	tag          string
	pairingOpen  bool
	goodbye      bool
	addrs        []netip.AddrPort
	ifaceIndex   int
}

type mdnsConfig struct {
	tag          string
	pairingOpen  bool
	interfaces   []mdnsBoundIface
	onDiscovered func(mdnsDiscoveredService)
	onDiagnostic func(string)
}

type mdnsService interface {
	io.Closer
	Update(tag string, pairingOpen bool)
	BrowseNow()
}
