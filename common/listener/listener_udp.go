package listener

import (
	"context"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/redir"
	"github.com/sagernet/sing/common/buf"
	sBufio "github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const udpOutputBatchSize = 128

func (l *Listener) ListenUDP() (net.PacketConn, error) {
	return l.ListenUDPWithConfig(net.ListenConfig{})
}

func (l *Listener) ListenUDPWithConfig(listenConfig net.ListenConfig) (net.PacketConn, error) {
	addresses := l.listenOptions.ListenAddresses(netip.AddrFrom4([4]byte{127, 0, 0, 1}))
	if l.listenOptions.RoutingMark != 0 {
		listenConfig.Control = control.Append(listenConfig.Control, control.RoutingMark(uint32(l.listenOptions.RoutingMark)))
	}
	if l.listenOptions.ReuseAddr {
		listenConfig.Control = control.Append(listenConfig.Control, control.ReuseAddr())
	}
	var udpFragment bool
	if l.listenOptions.UDPFragment != nil {
		udpFragment = *l.listenOptions.UDPFragment
	} else {
		udpFragment = l.listenOptions.UDPFragmentDefault
	}
	if udpFragment {
		listenConfig.Control = control.Append(listenConfig.Control, control.EnableUDPFragment())
	} else {
		listenConfig.Control = control.Append(listenConfig.Control, control.DisableUDPFragment())
	}
	if l.tproxy {
		listenConfig.Control = control.Append(listenConfig.Control, func(network, address string, conn syscall.RawConn) error {
			return control.Raw(conn, func(fd uintptr) error {
				return redir.TProxy(fd, !strings.HasSuffix(network, "4"), true)
			})
		})
	}
	if len(addresses) == 1 {
		bindAddr := M.SocksaddrFrom(addresses[0], l.listenOptions.ListenPort)
		udpConn, err := l.listenUDPSingle(bindAddr, listenConfig)
		if err != nil {
			return nil, err
		}
		l.udpConn = udpConn
		l.udpConns = []*net.UDPConn{udpConn}
		l.udpAddr = bindAddr
		return udpConn, nil
	}
	udpConns := make([]*net.UDPConn, 0, len(addresses))
	listenPort := l.listenOptions.ListenPort
	var firstBindAddr M.Socksaddr
	for index, addr := range addresses {
		bindAddr := M.SocksaddrFrom(addr, listenPort)
		udpConn, err := l.listenUDPSingle(bindAddr, listenConfig)
		if err != nil {
			for _, existing := range udpConns {
				_ = existing.Close()
			}
			return nil, err
		}
		if index == 0 {
			firstBindAddr = M.SocksaddrFromNet(udpConn.LocalAddr()).Unwrap()
			if listenPort == 0 {
				listenPort = firstBindAddr.Port
			}
		}
		udpConns = append(udpConns, udpConn)
	}
	l.udpConn = udpConns[0]
	l.udpConns = udpConns
	l.udpAddr = firstBindAddr
	l.udpPeerConn = make(map[netip.AddrPort]int)
	return newMultiPacketConn(udpConns), nil
}

func (l *Listener) listenUDPSingle(bindAddr M.Socksaddr, listenConfig net.ListenConfig) (*net.UDPConn, error) {
	var followInterface func(conn syscall.Conn)
	if l.listenOptions.BindInterface != "" {
		var bindFunc control.Func
		bindFunc, followInterface = l.followBindInterface()
		listenConfig.Control = control.Append(listenConfig.Control, bindFunc)
	}
	packetConn, err := ListenNetworkNamespace[net.PacketConn](l.ctx, l.listenOptions.NetNs, func() (net.PacketConn, error) {
		return listenConfig.ListenPacket(l.ctx, M.NetworkFromNetAddr(N.NetworkUDP, bindAddr.Addr), bindAddr.String())
	})
	if err != nil {
		return nil, err
	}
	udpConn := packetConn.(*net.UDPConn)
	if followInterface != nil {
		followInterface(udpConn)
	}
	l.logger.Info("udp server started at ", udpConn.LocalAddr())
	return udpConn, nil
}

func (l *Listener) DialContext(dialer net.Dialer, ctx context.Context, network string, address string) (net.Conn, error) {
	return ListenNetworkNamespace[net.Conn](l.ctx, l.listenOptions.NetNs, func() (net.Conn, error) {
		if l.listenOptions.BindInterface != "" {
			dialer.Control = control.Append(dialer.Control, l.bindInterfaceFunc())
		}
		if l.listenOptions.RoutingMark != 0 {
			dialer.Control = control.Append(dialer.Control, control.RoutingMark(uint32(l.listenOptions.RoutingMark)))
		}
		if l.listenOptions.ReuseAddr {
			dialer.Control = control.Append(dialer.Control, control.ReuseAddr())
		}
		return dialer.DialContext(ctx, network, address)
	})
}

func (l *Listener) ListenPacket(listenConfig net.ListenConfig, ctx context.Context, network string, address string) (net.PacketConn, error) {
	return ListenNetworkNamespace[net.PacketConn](l.ctx, l.listenOptions.NetNs, func() (net.PacketConn, error) {
		if l.listenOptions.BindInterface != "" {
			listenConfig.Control = control.Append(listenConfig.Control, l.bindInterfaceFunc())
		}
		if l.listenOptions.RoutingMark != 0 {
			listenConfig.Control = control.Append(listenConfig.Control, control.RoutingMark(uint32(l.listenOptions.RoutingMark)))
		}
		if l.listenOptions.ReuseAddr {
			listenConfig.Control = control.Append(listenConfig.Control, control.ReuseAddr())
		}
		return listenConfig.ListenPacket(ctx, network, address)
	})
}

func (l *Listener) UDPAddr() M.Socksaddr {
	return l.udpAddr
}

func (l *Listener) PacketWriter() N.PacketWriter {
	return (*packetWriter)(l)
}

func (l *Listener) loopUDPInMulti() {
	defer close(l.packetOutboundClosed)
	var wg sync.WaitGroup
	for index, conn := range l.udpConns {
		wg.Add(1)
		go func(connIndex int, udpConn *net.UDPConn) {
			defer wg.Done()
			l.loopUDPInConn(connIndex, udpConn)
		}(index, conn)
	}
	wg.Wait()
}

func (l *Listener) recordUDPPeer(source M.Socksaddr, index int) {
	if !source.IsValid() || !source.IsIP() {
		return
	}
	addrPort := netip.AddrPortFrom(source.Addr.Unmap(), source.Port)
	l.udpPeerAccess.Lock()
	if len(l.udpPeerConn) >= multiPacketPeerCacheLimit {
		clear(l.udpPeerConn)
	}
	l.udpPeerConn[addrPort] = index
	l.udpPeerAccess.Unlock()
}

func (l *Listener) loopUDPInConn(connIndex int, udpConn *net.UDPConn) {
	var (
		buffer    *buf.Buffer
		readCount int
	)
	if !l.threadUnsafePacketWriter {
		buffer = buf.NewPacket()
		defer buffer.Release()
		buffer.IncRef()
		defer buffer.DecRef()
	}
	if l.oobPacketHandler != nil {
		oob := make([]byte, 1024)
		for {
			if l.threadUnsafePacketWriter {
				buffer = buf.NewPacket()
			} else {
				buffer.Reset()
			}
			n, oobN, _, addr, err := udpConn.ReadMsgUDPAddrPort(buffer.FreeBytes(), oob)
			if err != nil {
				if l.threadUnsafePacketWriter {
					buffer.Release()
				}
				if l.shutdown.Load() && E.IsClosed(err) {
					return
				}
				udpConn.Close()
				l.logger.Error("udp listener closed: ", err)
				return
			}
			buffer.Truncate(n)
			source := M.SocksaddrFromNetIP(addr).Unwrap()
			l.recordUDPPeer(source, connIndex)
			l.oobPacketHandler.NewPacket(buffer, oob[:oobN], source)
			readCount++
			if readCount == sBufio.DefaultPacketReadBatchSize {
				readCount = 0
				runtime.Gosched()
			}
		}
	} else {
		for {
			if l.threadUnsafePacketWriter {
				buffer = buf.NewPacket()
			} else {
				buffer.Reset()
			}
			n, addr, err := udpConn.ReadFromUDPAddrPort(buffer.FreeBytes())
			if err != nil {
				if l.threadUnsafePacketWriter {
					buffer.Release()
				}
				if l.shutdown.Load() && E.IsClosed(err) {
					return
				}
				udpConn.Close()
				l.logger.Error("udp listener closed: ", err)
				return
			}
			buffer.Truncate(n)
			source := M.SocksaddrFromNetIP(addr).Unwrap()
			l.recordUDPPeer(source, connIndex)
			l.packetHandler.NewPacket(buffer, source)
			readCount++
			if readCount == sBufio.DefaultPacketReadBatchSize {
				readCount = 0
				runtime.Gosched()
			}
		}
	}
}

func (l *Listener) loopUDPIn() {
	defer close(l.packetOutboundClosed)
	if l.oobPacketHandler == nil {
		if batchHandler, isBatchHandler := l.packetHandler.(adapter.PacketBatchHandler); isBatchHandler {
			packetConn := sBufio.NewPacketConn(l.udpConn)
			if readWaiter, created := sBufio.CreatePacketBatchReadWaiter(packetConn); created {
				l.loopUDPInBatch(batchHandler, readWaiter)
				return
			}
		}
	}
	var (
		buffer    *buf.Buffer
		readCount int
	)
	if !l.threadUnsafePacketWriter {
		buffer = buf.NewPacket()
		defer buffer.Release()
		buffer.IncRef()
		defer buffer.DecRef()
	}
	if l.oobPacketHandler != nil {
		oob := make([]byte, 1024)
		for {
			if l.threadUnsafePacketWriter {
				buffer = buf.NewPacket()
			} else {
				buffer.Reset()
			}
			n, oobN, _, addr, err := l.udpConn.ReadMsgUDPAddrPort(buffer.FreeBytes(), oob)
			if err != nil {
				if l.threadUnsafePacketWriter {
					buffer.Release()
				}
				if l.shutdown.Load() && E.IsClosed(err) {
					return
				}
				l.udpConn.Close()
				l.logger.Error("udp listener closed: ", err)
				return
			}
			buffer.Truncate(n)
			l.oobPacketHandler.NewPacket(buffer, oob[:oobN], M.SocksaddrFromNetIP(addr).Unwrap())
			readCount++
			if readCount == sBufio.DefaultPacketReadBatchSize {
				readCount = 0
				runtime.Gosched()
			}
		}
	} else {
		for {
			if l.threadUnsafePacketWriter {
				buffer = buf.NewPacket()
			} else {
				buffer.Reset()
			}
			n, addr, err := l.udpConn.ReadFromUDPAddrPort(buffer.FreeBytes())
			if err != nil {
				if l.threadUnsafePacketWriter {
					buffer.Release()
				}
				if l.shutdown.Load() && E.IsClosed(err) {
					return
				}
				l.udpConn.Close()
				l.logger.Error("udp listener closed: ", err)
				return
			}
			buffer.Truncate(n)
			l.packetHandler.NewPacket(buffer, M.SocksaddrFromNetIP(addr).Unwrap())
			readCount++
			if readCount == sBufio.DefaultPacketReadBatchSize {
				readCount = 0
				runtime.Gosched()
			}
		}
	}
}

func (l *Listener) loopUDPInBatch(handler adapter.PacketBatchHandler, readWaiter N.PacketBatchReadWaiter) {
	readWaitOptions := N.ReadWaitOptions{
		BatchSize: sBufio.DefaultPacketReadBatchSize,
	}
	readWaiter.InitializeReadWaiter(readWaitOptions)
	for {
		buffers, sources, err := readWaiter.WaitReadPackets()
		if err != nil {
			buf.ReleaseMulti(buffers)
			if l.shutdown.Load() && E.IsClosed(err) {
				return
			}
			l.udpConn.Close()
			l.logger.Error("udp listener closed: ", err)
			return
		}
		fullBatch := len(buffers) == readWaitOptions.BatchSize
		handler.NewPacketBatch(buffers, sources)
		if fullBatch {
			runtime.Gosched()
		}
	}
}

func (l *Listener) loopUDPOut() {
	if len(l.udpConns) > 1 {
		l.loopUDPOutMulti()
		return
	}
	packetConn := sBufio.NewPacketConn(l.udpConn)
	batchWriter := sBufio.NewPacketBatchWriter(packetConn)
	packets := make([]*N.PacketBuffer, 0, udpOutputBatchSize)
	buffers := make([]*buf.Buffer, 0, udpOutputBatchSize)
	destinations := make([]M.Socksaddr, 0, udpOutputBatchSize)
	for {
		select {
		case packet := <-l.packetOutbound:
			packets = append(packets, packet)
		case <-l.packetOutboundClosed:
			l.releasePacketOutbound()
			return
		}
	drain:
		for len(packets) < udpOutputBatchSize {
			select {
			case packet := <-l.packetOutbound:
				packets = append(packets, packet)
			default:
				break drain
			}
		}
		for _, packet := range packets {
			buffers = append(buffers, packet.Buffer)
			destinations = append(destinations, packet.Destination)
		}
		err := batchWriter.WritePacketBatch(buffers, destinations)
		for _, packet := range packets {
			N.PutPacketBuffer(packet)
		}
		packets = packets[:0]
		buffers = buffers[:0]
		destinations = destinations[:0]
		if err != nil && !N.IsPacketTooBig(err) {
			if l.shutdown.Load() && E.IsClosed(err) {
				return
			}
			l.logger.Error("udp listener write back: ", err)
		}
	}
}

func (l *Listener) loopUDPOutMulti() {
	for {
		var packet *N.PacketBuffer
		select {
		case packet = <-l.packetOutbound:
		case <-l.packetOutboundClosed:
			l.releasePacketOutbound()
			return
		}
		targetConn := l.UDPConnForDestination(packet.Destination.AddrPort())
		_, err := targetConn.WriteToUDPAddrPort(packet.Buffer.Bytes(), packet.Destination.AddrPort())
		packet.Buffer.Release()
		N.PutPacketBuffer(packet)
		if err != nil && !N.IsPacketTooBig(err) {
			if l.shutdown.Load() && E.IsClosed(err) {
				return
			}
			l.logger.Error("udp listener write back: ", err)
		}
	}
}

func (l *Listener) releasePacketOutbound() {
	for {
		select {
		case packet := <-l.packetOutbound:
			packet.Buffer.Release()
			N.PutPacketBuffer(packet)
		default:
			return
		}
	}
}

type packetWriter Listener

func (w *packetWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	packet := N.NewPacketBuffer()
	packet.Buffer = buffer
	packet.Destination = destination
	select {
	case w.packetOutbound <- packet:
		return nil
	default:
		buffer.Release()
		N.PutPacketBuffer(packet)
		if w.shutdown.Load() {
			return os.ErrClosed
		}
		w.logger.Trace("dropped packet to ", destination)
		return nil
	}
}

func (w *packetWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if len(buffers) == 0 || len(buffers) != len(destinations) {
		buf.ReleaseMulti(buffers)
		return os.ErrInvalid
	}
	for index, buffer := range buffers {
		packet := N.NewPacketBuffer()
		packet.Buffer = buffer
		packet.Destination = destinations[index]
		select {
		case w.packetOutbound <- packet:
		default:
			buffer.Release()
			N.PutPacketBuffer(packet)
			buf.ReleaseMulti(buffers[index+1:])
			if w.shutdown.Load() {
				return os.ErrClosed
			}
			w.logger.Trace("dropped packet batch to ", destinations[index])
			return nil
		}
	}
	return nil
}

func (w *packetWriter) WriteIsThreadUnsafe() {
}
