package events

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

type resolverFunc func(ctx context.Context, host string) ([]netip.Addr, error)

func (f resolverFunc) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return f(ctx, host)
}

func TestValidateWebhookURLRejectsSSRF(t *testing.T) {
	ctx := context.Background()
	public := resolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})
	private := resolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.7")}, nil
	})
	mixed := resolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("127.0.0.1")}, nil
	})
	lookupErr := resolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("no such host")
	})
	empty := resolverFunc(func(context.Context, string) ([]netip.Addr, error) { return nil, nil })

	for _, tc := range []struct {
		name     string
		url      string
		resolver IPResolver
	}{
		{"http scheme", "http://example.com/hook", public},
		{"ftp scheme", "ftp://example.com/hook", public},
		{"missing scheme", "example.com/hook", public},
		{"missing host", "https:///hook", public},
		{"userinfo", "https://user:pass@example.com/hook", public},
		{"fragment", "https://example.com/hook#frag", public},
		{"loopback IPv4", "https://127.0.0.1/hook", public},
		{"loopback IPv4 port", "https://127.0.0.1:8443/hook", public},
		{"private 10/8", "https://10.1.2.3/hook", public},
		{"private 172.16/12", "https://172.16.0.1/hook", public},
		{"private 192.168/16", "https://192.168.1.1/hook", public},
		{"link-local metadata", "https://169.254.169.254/latest/meta-data", public},
		{"CGNAT", "https://100.64.0.1/hook", public},
		{"unspecified", "https://0.0.0.0/hook", public},
		{"IPv6 loopback", "https://[::1]/hook", public},
		{"IPv6 ULA", "https://[fc00::1]/hook", public},
		{"IPv6 link-local", "https://[fe80::1]/hook", public},
		{"IPv4-mapped loopback", "https://[::ffff:127.0.0.1]/hook", public},
		{"localhost name", "https://localhost/hook", public},
		{"localhost trailing dot", "https://localhost./hook", public},
		{"dot localhost", "https://sub.localhost/hook", public},
		{"dot local", "https://printer.local/hook", public},
		{"hostname resolves private", "https://internal.example/hook", private},
		{"hostname mixed public private", "https://rebind.example/hook", mixed},
		{"hostname lookup failure", "https://missing.example/hook", lookupErr},
		{"hostname empty answer", "https://empty.example/hook", empty},
		{"numeric host", "https://2130706433/hook", public},
		{"hex host", "https://0x7f000001/hook", public},
		{"single label host", "https://webhook/hook", public},
		{"bad port", "https://example.com:99999/hook", public},
		{"whitespace", "https://example.com/hook\n", public},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateWebhookURL(ctx, tc.url, tc.resolver); !errors.Is(err, ErrWebhookURLRejected) {
				t.Fatalf("ValidateWebhookURL(%q) error=%v, want ErrWebhookURLRejected", tc.url, err)
			}
		})
	}
}

func TestValidateWebhookURLAcceptsPublicHTTPS(t *testing.T) {
	ctx := context.Background()
	resolver := resolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})
	for _, raw := range []string{
		"https://hooks.example.com/events",
		"https://HOOKS.EXAMPLE.COM:8443/events?token=abc",
		"https://93.184.216.34/hook",
		"https://[2606:4700:4700::1111]/hook",
	} {
		u, err := ValidateWebhookURL(ctx, raw, resolver)
		if err != nil {
			t.Errorf("ValidateWebhookURL(%q): %v", raw, err)
			continue
		}
		if u == nil || u.Scheme != "https" {
			t.Errorf("URL = %+v", u)
		}
	}
}

func TestIsForbiddenWebhookIP(t *testing.T) {
	for _, raw := range []string{
		"0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254",
		"172.16.0.1", "192.168.0.1", "224.0.0.1", "255.255.255.255",
		"::", "::1", "fc00::1", "fe80::1", "ff02::1", "::ffff:10.0.0.1",
		"2001:db8::1",
	} {
		ip := netip.MustParseAddr(raw)
		if !IsForbiddenWebhookIP(ip) {
			t.Errorf("IsForbiddenWebhookIP(%s) = false, want true", raw)
		}
	}
	for _, raw := range []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"} {
		ip := netip.MustParseAddr(raw)
		if IsForbiddenWebhookIP(ip) {
			t.Errorf("IsForbiddenWebhookIP(%s) = true, want false", raw)
		}
	}
}
