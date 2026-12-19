package events

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ErrWebhookURLRejected is returned when a webhook URL fails the HTTPS/SSRF
// validation rules (DESIGN.md §6.2, SI-18).
var ErrWebhookURLRejected = errors.New("webhook URL rejected")

// ErrWebhookDNSFailure marks a transient resolver failure (timeout, SERVFAIL,
// context cancellation) as opposed to a policy rejection. Registration still
// returns ErrWebhookURLRejected, while delivery retries transient DNS failures
// within the 24h retry window instead of failing the event permanently.
var ErrWebhookDNSFailure = errors.New("webhook DNS resolution failed")

// IPResolver resolves hostnames for SSRF validation and pinned dialing.
type IPResolver interface {
	LookupIP(ctx context.Context, host string) ([]netip.Addr, error)
}

// SystemResolver uses the process DNS resolver.
type SystemResolver struct{}

// LookupIP implements IPResolver using net.DefaultResolver.
func (SystemResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if ip, ok := netip.AddrFromSlice(addr.IP); ok {
			out = append(out, ip.Unmap())
		}
	}
	return out, nil
}

var forbiddenWebhookPrefixes = []netip.Prefix{
	// IPv4 special/private/reserved ranges.
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	// IPv6 special/private/reserved ranges.
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// IsForbiddenWebhookIP reports whether ip is loopback, private, link-local,
// metadata, multicast or another non-public/reserved range that webhook
// targets must never reach. IPv4-mapped IPv6 addresses are unmapped first.
func IsForbiddenWebhookIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	if ip.Zone() != "" {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	for _, prefix := range forbiddenWebhookPrefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// ValidateWebhookURL enforces HTTPS-only webhook targets whose hostname
// resolves exclusively to public IP addresses. It rejects userinfo, fragments,
// whitespace, localhost/.local names, IP literals and DNS answers in any
// private/loopback/link-local/metadata/reserved range.
func ValidateWebhookURL(ctx context.Context, raw string, resolver IPResolver) (*url.URL, error) {
	if raw == "" || len(raw) > 2048 {
		return nil, fmt.Errorf("%w: URL must be 1..2048 characters", ErrWebhookURLRejected)
	}
	if strings.ContainsAny(raw, " \t\r\n\x00") {
		return nil, fmt.Errorf("%w: URL must not contain whitespace or control characters", ErrWebhookURLRejected)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed URL", ErrWebhookURLRejected)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("%w: HTTPS scheme is required", ErrWebhookURLRejected)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: userinfo is not allowed", ErrWebhookURLRejected)
	}
	if u.Fragment != "" {
		return nil, fmt.Errorf("%w: fragments are not allowed", ErrWebhookURLRejected)
	}
	host := u.Hostname()
	if strings.TrimSpace(host) == "" || u.Host == "" {
		return nil, fmt.Errorf("%w: hostname is required", ErrWebhookURLRejected)
	}
	if u.Port() != "" {
		port, err := strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("%w: invalid port", ErrWebhookURLRejected)
		}
	}
	if strings.Contains(host, "%") {
		return nil, fmt.Errorf("%w: IPv6 zone identifiers are not allowed", ErrWebhookURLRejected)
	}
	normalized := strings.ToLower(strings.TrimSuffix(host, "."))
	if normalized == "" {
		return nil, fmt.Errorf("%w: hostname is required", ErrWebhookURLRejected)
	}
	if normalized == "localhost" || strings.HasSuffix(normalized, ".localhost") || strings.HasSuffix(normalized, ".local") {
		return nil, fmt.Errorf("%w: local hostnames are not allowed", ErrWebhookURLRejected)
	}
	if ip, err := netip.ParseAddr(normalized); err == nil {
		if IsForbiddenWebhookIP(ip) {
			return nil, fmt.Errorf("%w: private or reserved IP address", ErrWebhookURLRejected)
		}
		return u, nil
	}
	if err := validatePublicHostnameSyntax(normalized); err != nil {
		return nil, err
	}
	if resolver == nil {
		resolver = SystemResolver{}
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := resolver.LookupIP(lookupCtx, normalized)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("%w: %w: hostname could not be resolved to a public address", ErrWebhookURLRejected, ErrWebhookDNSFailure)
	}
	for _, ip := range ips {
		if IsForbiddenWebhookIP(ip) {
			return nil, fmt.Errorf("%w: hostname resolves to a private or reserved address", ErrWebhookURLRejected)
		}
	}
	return u, nil
}

// validatePublicHostnameSyntax rejects single-label names and ambiguous
// numeric/hex IP encodings such as 2130706433 or 0x7f000001 before DNS
// resolution can reinterpret them as loopback/private addresses.
func validatePublicHostnameSyntax(host string) error {
	if !strings.Contains(host, ".") {
		return fmt.Errorf("%w: hostname must be a fully-qualified public name", ErrWebhookURLRejected)
	}
	labels := strings.Split(host, ".")
	allNumeric := true
	for _, label := range labels {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("%w: invalid hostname label", ErrWebhookURLRejected)
		}
		allDigits := true
		for i := 0; i < len(label); i++ {
			if label[i] < '0' || label[i] > '9' {
				allDigits = false
				break
			}
		}
		hexLiteral := len(label) > 2 && label[0] == '0' && (label[1] == 'x' || label[1] == 'X')
		if hexLiteral {
			for i := 2; i < len(label); i++ {
				c := label[i]
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
					hexLiteral = false
					break
				}
			}
		}
		if !allDigits && !hexLiteral {
			allNumeric = false
		}
	}
	if allNumeric {
		return fmt.Errorf("%w: ambiguous numeric hostname", ErrWebhookURLRejected)
	}
	return nil
}

func resolvedAllowedIPs(ctx context.Context, host string, resolver IPResolver) ([]netip.Addr, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return nil, fmt.Errorf("%w: hostname is required", ErrWebhookURLRejected)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if IsForbiddenWebhookIP(ip) {
			return nil, fmt.Errorf("%w: private or reserved IP address", ErrWebhookURLRejected)
		}
		return []netip.Addr{ip.Unmap()}, nil
	}
	if err := validatePublicHostnameSyntax(host); err != nil {
		return nil, err
	}
	if resolver == nil {
		resolver = SystemResolver{}
	}
	ips, err := resolver.LookupIP(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("%w: %w: hostname could not be resolved to a public address", ErrWebhookURLRejected, ErrWebhookDNSFailure)
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if IsForbiddenWebhookIP(ip) {
			return nil, fmt.Errorf("%w: hostname resolves to a private or reserved address", ErrWebhookURLRejected)
		}
		out = append(out, ip.Unmap())
	}
	return out, nil
}
