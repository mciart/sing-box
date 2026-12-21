package listener

import (
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

const multiPacketPeerCacheLimit = 4096

type multiAcceptResult struct {
	conn net.Conn
	err  error
}

type multiTCPListener struct {
	listeners []net.Listener
	acceptCh  chan multiAcceptResult
	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func newMultiTCPListener(listeners []net.Listener) net.Listener {
	m := &multiTCPListener{
		listeners: listeners,
		acceptCh:  make(chan multiAcceptResult, len(listeners)*16),
		done:      make(chan struct{}),
	}
	for _, ln := range listeners {
		m.wg.Add(1)
		go m.acceptLoop(ln)
	}
	go func() {
		m.wg.Wait()
		close(m.acceptCh)
	}()
	return m
}

func (m *multiTCPListener) acceptLoop(ln net.Listener) {
	defer m.wg.Done()
	var acceptDelay time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-m.done:
				return
			default:
			}
			if E.IsClosed(err) {
				return
			}
			//nolint:staticcheck
			if netErr, ok := err.(net.Error); ok && netErr.Temporary() {
				if acceptDelay == 0 {
					acceptDelay = 5 * time.Millisecond
				} else {
					acceptDelay = min(2*acceptDelay, time.Second)
				}
				timer := time.NewTimer(acceptDelay)
				select {
				case <-m.done:
					timer.Stop()
					return
				case <-timer.C:
				}
				continue
			}
			select {
			case m.acceptCh <- multiAcceptResult{err: err}:
			case <-m.done:
			}
			return
		}
		acceptDelay = 0
		select {
		case m.acceptCh <- multiAcceptResult{conn: conn}:
		case <-m.done:
			conn.Close()
			return
		}
	}
}

func (m *multiTCPListener) Accept() (net.Conn, error) {
	select {
	case res, ok := <-m.acceptCh:
		if !ok {
			return nil, net.ErrClosed
		}
		return res.conn, res.err
	case <-m.done:
		return nil, net.ErrClosed
	}
}

func (m *multiTCPListener) Close() error {
	var err error
	m.closeOnce.Do(func() {
		close(m.done)
		for _, ln := range m.listeners {
			err = E.Errors(err, ln.Close())
		}
	})
	return err
}

func (m *multiTCPListener) Addr() net.Addr {
	return m.listeners[0].Addr()
}

type multiPacketResult struct {
	buffer *buf.Buffer
	addr   net.Addr
	err    error
}

type multiPacketConn struct {
	conns         []*net.UDPConn
	readCh        chan multiPacketResult
	done          chan struct{}
	closeOnce     sync.Once
	wg            sync.WaitGroup
	peerAccess    sync.RWMutex
	peerConn      map[netip.AddrPort]int
	readDeadline  atomic.Pointer[time.Time]
	deadlineWake  chan struct{}
	deadlineMutex sync.Mutex
}

func newMultiPacketConn(conns []*net.UDPConn) net.PacketConn {
	m := &multiPacketConn{
		conns:        conns,
		readCh:       make(chan multiPacketResult, len(conns)*32),
		done:         make(chan struct{}),
		peerConn:     make(map[netip.AddrPort]int),
		deadlineWake: make(chan struct{}),
	}
	for index, conn := range conns {
		m.wg.Add(1)
		go m.readLoop(index, conn)
	}
	go func() {
		m.wg.Wait()
		close(m.readCh)
	}()
	return m
}

func (m *multiPacketConn) readLoop(index int, conn *net.UDPConn) {
	defer m.wg.Done()
	for {
		buffer := buf.NewPacket()
		n, addrPort, err := conn.ReadFromUDPAddrPort(buffer.FreeBytes())
		if err != nil {
			buffer.Release()
			select {
			case <-m.done:
				return
			default:
			}
			if E.IsClosed(err) {
				return
			}
			select {
			case m.readCh <- multiPacketResult{err: err}:
			case <-m.done:
			}
			return
		}
		buffer.Truncate(n)
		unmapped := netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port())
		m.recordPeer(unmapped, index)
		udpAddr := net.UDPAddrFromAddrPort(unmapped)
		select {
		case m.readCh <- multiPacketResult{buffer: buffer, addr: udpAddr}:
		case <-m.done:
			buffer.Release()
			return
		}
	}
}

func (m *multiPacketConn) recordPeer(addrPort netip.AddrPort, index int) {
	m.peerAccess.Lock()
	if len(m.peerConn) >= multiPacketPeerCacheLimit {
		clear(m.peerConn)
	}
	m.peerConn[addrPort] = index
	m.peerAccess.Unlock()
}

func (m *multiPacketConn) connForDestination(addrPort netip.AddrPort) *net.UDPConn {
	unmapped := netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port())
	m.peerAccess.RLock()
	index, loaded := m.peerConn[unmapped]
	m.peerAccess.RUnlock()
	if loaded && index >= 0 && index < len(m.conns) {
		return m.conns[index]
	}
	return selectUDPConnByFamily(m.conns, unmapped.Addr())
}

func selectUDPConnByFamily(conns []*net.UDPConn, target netip.Addr) *net.UDPConn {
	if len(conns) == 0 {
		return nil
	}
	wantV6 := target.IsValid() && target.Is6()
	for _, conn := range conns {
		local := M.SocksaddrFromNet(conn.LocalAddr()).Unwrap().Addr
		if !local.IsValid() {
			continue
		}
		if wantV6 && local.Is6() {
			return conn
		}
		if !wantV6 && local.Is4() {
			return conn
		}
	}
	return conns[0]
}

func (m *multiPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		var (
			deadlineCh <-chan time.Time
			timer      *time.Timer
		)
		if dl := m.readDeadline.Load(); dl != nil && !dl.IsZero() {
			wait := time.Until(*dl)
			if wait <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(wait)
			deadlineCh = timer.C
		}
		m.deadlineMutex.Lock()
		wakeCh := m.deadlineWake
		m.deadlineMutex.Unlock()

		select {
		case res, ok := <-m.readCh:
			if timer != nil {
				timer.Stop()
			}
			if !ok {
				return 0, nil, net.ErrClosed
			}
			if res.err != nil {
				return 0, nil, res.err
			}
			n := copy(p, res.buffer.Bytes())
			res.buffer.Release()
			return n, res.addr, nil
		case <-m.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-deadlineCh:
			return 0, nil, os.ErrDeadlineExceeded
		case <-wakeCh:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (m *multiPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-m.done:
		return 0, net.ErrClosed
	default:
	}
	var target *net.UDPConn
	if udpAddr, ok := addr.(*net.UDPAddr); ok {
		target = m.connForDestination(udpAddr.AddrPort())
	} else {
		socksAddr := M.SocksaddrFromNet(addr)
		if socksAddr.IsValid() && socksAddr.IsIP() {
			target = m.connForDestination(socksAddr.AddrPort())
		} else {
			target = m.conns[0]
		}
	}
	return target.WriteTo(p, addr)
}

func (m *multiPacketConn) Close() error {
	var err error
	m.closeOnce.Do(func() {
		close(m.done)
		for _, conn := range m.conns {
			err = E.Errors(err, conn.Close())
		}
		go func() {
			for res := range m.readCh {
				if res.buffer != nil {
					res.buffer.Release()
				}
			}
		}()
	})
	return err
}

func (m *multiPacketConn) LocalAddr() net.Addr {
	return m.conns[0].LocalAddr()
}

func (m *multiPacketConn) SetDeadline(t time.Time) error {
	return E.Errors(m.SetReadDeadline(t), m.SetWriteDeadline(t))
}

func (m *multiPacketConn) SetReadDeadline(t time.Time) error {
	m.deadlineMutex.Lock()
	if t.IsZero() {
		m.readDeadline.Store(nil)
	} else {
		m.readDeadline.Store(common.Ptr(t))
	}
	close(m.deadlineWake)
	m.deadlineWake = make(chan struct{})
	m.deadlineMutex.Unlock()
	return nil
}

func (m *multiPacketConn) SetWriteDeadline(t time.Time) error {
	var err error
	for _, conn := range m.conns {
		err = E.Errors(err, conn.SetWriteDeadline(t))
	}
	return err
}
