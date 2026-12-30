package mesh

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

const defaultControlURL = "https://controlplane.tailscale.com"

var (
	// ErrInvalidControlURL reports a malformed or unsafe coordination server URL.
	ErrInvalidControlURL = errors.New("control server URL must be an https:// origin without path, credentials, or local address")
	// ErrInvalidAuthKey reports a malformed, unsupported, or inapplicable pre-auth key.
	ErrInvalidAuthKey = errors.New("invalid pre-auth key")
	// ErrAlreadyEnrolled reports an auth-key enrollment attempt on an already-enrolled node.
	ErrAlreadyEnrolled = errors.New("node is already enrolled; sign out of Tailscale before using a pre-auth key")
)

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// normalizeControlURL validates and canonicalizes a coordination server URL.
// Empty or official Tailscale control URL ("https://controlplane.tailscale.com",
// with or without ":443") canonicalizes to "". Custom Headscale URLs must be
// strict https:// origins with an empty path ("" or "/"), no credentials, query,
// or fragment, and a valid non-local host. Redundant ":443" is stripped to match
// JS `new URL().origin`.
func normalizeControlURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > 512 {
		return "", ErrInvalidControlURL
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", ErrInvalidControlURL
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", ErrInvalidControlURL
	}
	// tailscale.com/control/ts2021/client.go strips path prefixes and hardcodes
	// /ts2021, so non-empty paths would silently talk to the wrong endpoint.
	if u.Path != "" && u.Path != "/" {
		return "", ErrInvalidControlURL
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", ErrInvalidControlURL
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "", ErrInvalidControlURL
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if !ip.IsValid() || ip.Zone() != "" ||
			ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() ||
			ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
			cgnatPrefix.Contains(ip) {
			return "", ErrInvalidControlURL
		}
		host = ip.String()
	} else {
		if !validControlHostname(host) {
			return "", ErrInvalidControlURL
		}
	}
	port := u.Port()
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != port {
			return "", ErrInvalidControlURL
		}
		if p == 443 {
			port = ""
		}
	}
	var hostPort string
	if port != "" {
		hostPort = net.JoinHostPort(host, port)
	} else if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
		hostPort = "[" + host + "]"
	} else {
		hostPort = host
	}
	canonical := "https://" + hostPort
	if canonical == defaultControlURL {
		return "", nil
	}
	return canonical, nil
}

func validControlHostname(host string) bool {
	if host == "" || len(host) > 253 || strings.HasSuffix(host, ".") || strings.HasPrefix(host, ".") {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	// Reject numeric-only or hex/octal IPv4 aliases (e.g. 2130706433,
	// 0x7f000001, 0177.0.0.1, 127.1) that bypass netip.ParseAddr loopback checks.
	last := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return false
	}
	if strings.HasPrefix(last, "0x") && len(last) > 2 {
		allHex := true
		for i := 2; i < len(last); i++ {
			c := last[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				allHex = false
				break
			}
		}
		if allHex {
			return false
		}
	}
	return true
}

// effectiveControlURL maps stored "" explicitly to Tailscale's default control
// URL so tsnet never falls back to ambient TS_CONTROL_URL.
func effectiveControlURL(stored string) string {
	if stored == "" {
		return defaultControlURL
	}
	return stored
}

func canonicalHTTPSOrigin(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", false
	}
	port := u.Port()
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != port {
			return "", false
		}
		if p == 443 {
			port = ""
		}
	}
	if port != "" {
		return "https://" + net.JoinHostPort(host, port), true
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
		return "https://[" + host + "]", true
	}
	return "https://" + host, true
}

// safeAuthURL validates an interactive login URL against official Tailscale origins.
func safeAuthURL(value string) bool {
	return safeAuthURLForControl(value, "")
}

// safeAuthURLForControl validates an interactive login URL strictly against the
// active run's configured control server origin.
func safeAuthURLForControl(value, runControlURL string) bool {
	origin, ok := canonicalHTTPSOrigin(value)
	if !ok {
		return false
	}
	if runControlURL == "" {
		return origin == "https://login.tailscale.com" || origin == defaultControlURL
	}
	expected, ok := canonicalHTTPSOrigin(runControlURL)
	if !ok {
		return false
	}
	return origin == expected
}

// validateAuthKey rejects malformed, whitespace-containing, or OAuth client
// secret keys (ts_omit_oauthkey compiles out OAuth secret exchange).
func validateAuthKey(key string) error {
	if key == "" || len(key) > 512 {
		return ErrInvalidAuthKey
	}
	if strings.HasPrefix(key, "tskey-client-") {
		return fmt.Errorf("Tailscale OAuth client secrets (tskey-client-) are not supported; use a pre-auth key (%w)", ErrInvalidAuthKey)
	}
	for _, r := range key {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return ErrInvalidAuthKey
		}
	}
	return nil
}
