package listener

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
	N "github.com/sagernet/sing/common/network"
)

func TestListenOptionsJSON(t *testing.T) {
	defaultAddr := netip.MustParseAddr("127.0.0.1")

	var omitted option.ListenOptions
	if err := json.Unmarshal([]byte(`{"listen_port":443}`), &omitted); err != nil {
		t.Fatalf("unmarshal omitted listen: %v", err)
	}
	addrs := omitted.ListenAddresses(defaultAddr)
	if len(addrs) != 1 || addrs[0] != defaultAddr {
		t.Fatalf("expected default [%s], got %v", defaultAddr, addrs)
	}

	var single option.ListenOptions
	if err := json.Unmarshal([]byte(`{"listen":"192.0.2.1","listen_port":443}`), &single); err != nil {
		t.Fatalf("unmarshal single listen: %v", err)
	}
	addrs = single.ListenAddresses(defaultAddr)
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("expected [192.0.2.1], got %v", addrs)
	}

	var multi option.ListenOptions
	if err := json.Unmarshal([]byte(`{"listen":["192.0.2.1","2001:db8::1","192.0.2.1"],"listen_port":443}`), &multi); err != nil {
		t.Fatalf("unmarshal multi listen: %v", err)
	}
	addrs = multi.ListenAddresses(defaultAddr)
	if len(addrs) != 2 || addrs[0] != netip.MustParseAddr("192.0.2.1") || addrs[1] != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("expected deduplicated [192.0.2.1 2001:db8::1], got %v", addrs)
	}
}

func TestMultiTCPListener(t *testing.T) {
	l := New(Options{
		Context: context.Background(),
		Logger:  log.NewNOPFactory().Logger(),
		Network: []string{N.NetworkTCP},
		Listen: option.ListenOptions{
			Listen: badoption.Listable[badoption.Addr]{
				badoption.Addr(netip.MustParseAddr("127.0.0.1")),
				badoption.Addr(netip.MustParseAddr("::1")),
			},
			ListenPort: 0,
		},
	})
	ln, err := l.ListenTCP()
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer l.Close()

	port := ln.Addr().(*net.TCPAddr).Port
	errCh := make(chan error, 2)
	go func() {
		for range 2 {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				errCh <- acceptErr
				return
			}
			_, _ = conn.Write([]byte(conn.LocalAddr().(*net.TCPAddr).IP.String()))
			_ = conn.Close()
		}
		errCh <- nil
	}()

	for _, target := range []string{"127.0.0.1", "::1"} {
		conn, dialErr := net.DialTimeout("tcp", net.JoinHostPort(target, strconv.Itoa(port)), 2*time.Second)
		if dialErr != nil {
			t.Fatalf("dial %s:%d failed: %v", target, port, dialErr)
		}
		data, readErr := io.ReadAll(conn)
		_ = conn.Close()
		if readErr != nil {
			t.Fatalf("read from %s failed: %v", target, readErr)
		}
		if string(data) != target {
			t.Fatalf("expected local addr %s, got %s", target, string(data))
		}
	}

	if acceptErr := <-errCh; acceptErr != nil {
		t.Fatalf("accept loop failed: %v", acceptErr)
	}
}

func TestMultiUDPListener(t *testing.T) {
	l := New(Options{
		Context: context.Background(),
		Logger:  log.NewNOPFactory().Logger(),
		Network: []string{N.NetworkUDP},
		Listen: option.ListenOptions{
			Listen: badoption.Listable[badoption.Addr]{
				badoption.Addr(netip.MustParseAddr("127.0.0.1")),
				badoption.Addr(netip.MustParseAddr("::1")),
			},
			ListenPort: 0,
		},
	})
	pc, err := l.ListenUDP()
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer l.Close()

	port := pc.LocalAddr().(*net.UDPAddr).Port
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 128)
		for range 2 {
			n, addr, readErr := pc.ReadFrom(buf)
			if readErr != nil {
				done <- readErr
				return
			}
			if _, writeErr := pc.WriteTo(buf[:n], addr); writeErr != nil {
				done <- writeErr
				return
			}
		}
		done <- nil
	}()

	for _, target := range []string{"127.0.0.1", "::1"} {
		conn, dialErr := net.DialTimeout("udp", net.JoinHostPort(target, strconv.Itoa(port)), 2*time.Second)
		if dialErr != nil {
			t.Fatalf("dial udp %s:%d failed: %v", target, port, dialErr)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		msg := "hello-" + target
		if _, err := conn.Write([]byte(msg)); err != nil {
			_ = conn.Close()
			t.Fatalf("write udp %s failed: %v", target, err)
		}
		reply := make([]byte, 64)
		n, err := conn.Read(reply)
		_ = conn.Close()
		if err != nil {
			t.Fatalf("read udp %s failed: %v", target, err)
		}
		if string(reply[:n]) != msg {
			t.Fatalf("expected %q, got %q", msg, string(reply[:n]))
		}
	}

	if err := <-done; err != nil {
		t.Fatalf("server loop failed: %v", err)
	}
}
