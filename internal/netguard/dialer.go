package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

var (
	// ErrBlockedAddress is returned when a destination resolves to a disallowed IP.
	ErrBlockedAddress = errors.New("destination address is blocked by SSRF policy")

	alwaysBlockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // "this network" / unspecified
		netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT / shared address space (also Alibaba metadata 100.100.100.200)
		netip.MustParsePrefix("127.0.0.0/8"),     // IPv4 loopback
		netip.MustParsePrefix("169.254.0.0/16"),  // IPv4 link-local / cloud metadata (169.254.169.254)
		netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
		netip.MustParsePrefix("192.88.99.0/24"),  // deprecated 6to4 relay anycast (RFC 7526)
		netip.MustParsePrefix("224.0.0.0/4"),     // IPv4 multicast
		netip.MustParsePrefix("240.0.0.0/4"),     // IPv4 reserved
		netip.MustParsePrefix("::/128"),          // IPv6 unspecified
		netip.MustParsePrefix("::1/128"),         // IPv6 loopback
		netip.MustParsePrefix("::/96"),           // deprecated IPv4-compatible IPv6
		netip.MustParsePrefix("::ffff:0:0:0/96"), // IPv4-translated IPv6 (RFC 2765)
		netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known prefix (can embed IPv4)
		netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 local-use prefix (can embed IPv4)
		netip.MustParsePrefix("2001::/32"),       // Teredo tunneling (can embed IPv4)
		netip.MustParsePrefix("2002::/16"),       // 6to4 tunneling (can embed IPv4)
		netip.MustParsePrefix("fe80::/10"),       // IPv6 link-local
		netip.MustParsePrefix("fec0::/10"),       // deprecated IPv6 site-local (RFC 3879)
		netip.MustParsePrefix("ff00::/8"),        // IPv6 multicast
	}

	privateLANPrefixes = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),     // RFC1918
		netip.MustParsePrefix("172.16.0.0/12"),  // RFC1918
		netip.MustParsePrefix("192.168.0.0/16"), // RFC1918
		netip.MustParsePrefix("fc00::/7"),       // IPv6 ULA
	}
)

// Resolver abstracts DNS resolution for deterministic unit testing.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// Dialer enforces SSRF protection by resolving DNS once, validating every IP,
// and dialing the validated IP literal directly (preventing DNS rebinding).
type Dialer struct {
	AllowPrivateLAN bool
	Timeout         time.Duration
	Resolver        Resolver
	BaseDialer      *net.Dialer
}

// NewDialer constructs an SSRF-safe dialer.
func NewDialer(allowPrivateLAN bool, timeout time.Duration) *Dialer {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &Dialer{
		AllowPrivateLAN: allowPrivateLAN,
		Timeout:         timeout,
		Resolver:        net.DefaultResolver,
		BaseDialer: &net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		},
	}
}

// CheckAddr checks whether an IP address is permitted under the dialer's policy.
func CheckAddr(addr netip.Addr, allowPrivateLAN bool) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid IP", ErrBlockedAddress)
	}
	// Strip zone and unmap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1).
	addr = addr.WithZone("").Unmap()

	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() {
		return fmt.Errorf("%w: %s", ErrBlockedAddress, addr)
	}

	for _, p := range alwaysBlockedPrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("%w: %s", ErrBlockedAddress, addr)
		}
	}

	if !allowPrivateLAN {
		for _, p := range privateLANPrefixes {
			if p.Contains(addr) {
				return fmt.Errorf("%w: private network %s", ErrBlockedAddress, addr)
			}
		}
	}

	return nil
}

// ResolveAndValidate resolves host (or parses an IP literal), validates every
// returned address against SSRF rules, and returns the validated addresses.
func (d *Dialer) ResolveAndValidate(ctx context.Context, host string) ([]netip.Addr, error) {
	if host == "" {
		return nil, fmt.Errorf("%w: empty host", ErrBlockedAddress)
	}

	if lit, err := netip.ParseAddr(host); err == nil {
		unmapped := lit.WithZone("").Unmap()
		if err := CheckAddr(unmapped, d.AllowPrivateLAN); err != nil {
			return nil, err
		}
		return []netip.Addr{unmapped}, nil
	}

	resolver := d.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	ips, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve %q: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("resolve %q: no addresses found", host)
	}

	validated := make([]netip.Addr, 0, len(ips))
	for _, ipAddr := range ips {
		addr, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			return nil, fmt.Errorf("%w: invalid resolved IP for %q", ErrBlockedAddress, host)
		}
		unmapped := addr.WithZone("").Unmap()
		// Fail closed if ANY resolved record points to a blocked address.
		if err := CheckAddr(unmapped, d.AllowPrivateLAN); err != nil {
			return nil, fmt.Errorf("host %q resolved to blocked address: %w", host, err)
		}
		validated = append(validated, unmapped)
	}

	return validated, nil
}

// DialContext resolves, validates, and connects to a validated IP literal.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", address, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}

	addrs, err := d.ResolveAndValidate(ctx, host)
	if err != nil {
		return nil, err
	}

	base := d.BaseDialer
	if base == nil {
		timeout := d.Timeout
		if timeout <= 0 {
			timeout = 15 * time.Second
		}
		base = &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	}

	var lastErr error
	for _, addr := range addrs {
		target := net.JoinHostPort(addr.String(), portStr)
		conn, err := base.DialContext(ctx, network, target)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
