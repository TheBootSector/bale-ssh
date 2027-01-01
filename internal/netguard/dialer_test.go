package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

type staticResolver struct {
	ips map[string][]net.IPAddr
}

func (r staticResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	ips, ok := r.ips[host]
	if !ok {
		return nil, errors.New("not found")
	}
	return ips, nil
}

func TestCheckAddr(t *testing.T) {
	tests := []struct {
		ip        string
		allowLAN  bool
		wantBlock bool
	}{
		// Public IPs
		{"1.1.1.1", false, false},
		{"8.8.8.8", false, false},
		{"185.10.20.30", false, false},
		{"2606:4700:4700::1111", false, false},
		// Loopback
		{"127.0.0.1", false, true},
		{"127.0.0.1", true, true},
		{"127.255.255.254", false, true},
		{"::1", false, true},
		{"::1", true, true},
		{"::ffff:127.0.0.1", false, true},
		{"::ffff:127.0.0.1", true, true},
		// Metadata & link-local
		{"169.254.169.254", false, true},
		{"169.254.169.254", true, true},
		{"::ffff:169.254.169.254", false, true},
		{"fe80::1", false, true},
		{"fe80::1", true, true},
		// RFC1918 & ULA
		{"10.0.0.1", false, true},
		{"10.0.0.1", true, false},
		{"172.16.0.5", false, true},
		{"172.16.0.5", true, false},
		{"192.168.1.1", false, true},
		{"192.168.1.1", true, false},
		{"::ffff:192.168.1.1", false, true},
		{"::ffff:192.168.1.1", true, false},
		{"fd00::1", false, true},
		{"fd00::1", true, false},
		// Unspecified, multicast, CGNAT, reserved
		{"0.0.0.0", false, true},
		{"0.1.2.3", false, true},
		{"::", false, true},
		{"100.64.0.1", false, true},
		{"100.100.100.200", true, true},
		{"224.0.0.1", false, true},
		{"ff02::1", false, true},
		{"255.255.255.255", false, true},
		// IPv6 transition mechanisms that can embed IPv4 loopback/metadata
		{"64:ff9b::7f00:1", false, true},
		{"64:ff9b::a9fe:a9fe", true, true},
		{"64:ff9b:1::1", true, true},
		{"2001::1", true, true},
		{"2002:7f00:1::1", true, true},
		{"2002:a9fe:a9fe::1", true, true},
		{"192.88.99.1", true, true},
		{"::ffff:0:127.0.0.1", true, true},
		{"fec0::1", true, true},
		{"fe80::1%eth0", true, true},
		{"::ffff:127.0.0.1%eth0", true, true},
	}

	for _, tc := range tests {
		addr := netip.MustParseAddr(tc.ip)
		err := CheckAddr(addr, tc.allowLAN)
		if tc.wantBlock && !errors.Is(err, ErrBlockedAddress) {
			t.Errorf("CheckAddr(%s, allowLAN=%v) = %v, want ErrBlockedAddress", tc.ip, tc.allowLAN, err)
		}
		if !tc.wantBlock && err != nil {
			t.Errorf("CheckAddr(%s, allowLAN=%v) = %v, want nil", tc.ip, tc.allowLAN, err)
		}
	}
}

func TestDialerMixedDNSFailsClosed(t *testing.T) {
	d := NewDialer(false, time.Second)
	d.Resolver = staticResolver{
		ips: map[string][]net.IPAddr{
			"evil.example": {
				{IP: net.ParseIP("93.184.216.34")},
				{IP: net.ParseIP("169.254.169.254")},
			},
			"lan.example": {
				{IP: net.ParseIP("192.168.10.2")},
			},
			"public.example": {
				{IP: net.ParseIP("93.184.216.34")},
			},
		},
	}

	if _, err := d.ResolveAndValidate(context.Background(), "evil.example"); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected evil.example to fail closed, got %v", err)
	}
	if _, err := d.ResolveAndValidate(context.Background(), "lan.example"); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected lan.example to be blocked, got %v", err)
	}
	addrs, err := d.ResolveAndValidate(context.Background(), "public.example")
	if err != nil || len(addrs) != 1 {
		t.Fatalf("expected public.example to pass, got %v, %v", addrs, err)
	}

	d.AllowPrivateLAN = true
	if _, err := d.ResolveAndValidate(context.Background(), "lan.example"); err != nil {
		t.Fatalf("expected lan.example to pass when AllowPrivateLAN=true, got %v", err)
	}
	if _, err := d.ResolveAndValidate(context.Background(), "evil.example"); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected evil.example metadata IP still blocked when AllowPrivateLAN=true, got %v", err)
	}
}

func TestDialerBlocksLoopbackDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	d := NewDialer(true, time.Second)
	conn, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
	if conn != nil {
		_ = conn.Close()
	}
	if !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected loopback dial blocked even with AllowPrivateLAN=true, got %v", err)
	}
	if _, err := d.ResolveAndValidate(context.Background(), ""); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected empty host blocked, got %v", err)
	}
	for _, badPort := range []string{"1.1.1.1:0", "1.1.1.1:65536", "1.1.1.1:abc"} {
		if _, err := d.DialContext(context.Background(), "tcp", badPort); err == nil {
			t.Fatalf("expected invalid port error for %q", badPort)
		}
	}
}
