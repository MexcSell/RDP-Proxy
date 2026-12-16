package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestExistingSessions(t *testing.T) {
	flows := make(sessions)
	p := make([]byte, 40)
	p[0] = 0x45
	p[9] = 6
	for _, step := range []struct {
		flags byte
		want  bool
	}{{16, false}, {18, false}, {2, true}, {16, true}, {4, true}, {16, false}} {
		p[33] = step.flags
		if flows.intercept(p, time.Now()) != step.want {
			t.Fatal(step)
		}
	}
}

// Simulate Windows and the proxy on opposite ends of an in-memory link.
func virtualClient(t *testing.T, b *backend) *stack.Stack {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	left, right := channel.New(128, 1500, ""), channel.New(128, 1500, "")
	client, e := core.CreateStack(&core.Config{LinkEndpoint: left, TransportHandler: b})
	if e != nil {
		t.Fatal(e)
	}
	router, e := core.CreateStack(&core.Config{LinkEndpoint: right, TransportHandler: b})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { cancel(); client.Close(); router.Close() })
	addr := tcpip.AddrFrom4([4]byte{10, 0, 0, 1})
	if err := client.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: addr.WithPrefix()}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	bridge := func(src, dst *channel.Endpoint) {
		flows := make(sessions)
		for {
			pkt := src.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			pkt.DecRef()
			p := append([]byte(nil), v.AsSlice()...)
			v.Release()
			if src == left && !flows.intercept(p, time.Now()) {
				continue
			}
			in := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
			dst.InjectInbound(ipv4.ProtocolNumber, in)
			in.DecRef()
		}
	}
	go bridge(left, right)
	go bridge(right, left)
	return client
}

func TestRelay(t *testing.T) {
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	relay, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer relay.Close()
	b := &backend{Port: ln.Addr().(*net.TCPAddr).Port, User: "x", Password: "y", UDP: true}
	go func() {
		for range 2 {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				p := make([]byte, 10)
				if _, e := io.ReadFull(c, p[:3]); e != nil {
					return
				}
				c.Write([]byte{5, 2})
				if _, e := io.ReadFull(c, p[:5]); e != nil || string(p[:5]) != "\x01\x01x\x01y" {
					return
				}
				c.Write([]byte{1, 0})
				if _, e := io.ReadFull(c, p); e != nil {
					return
				}
				if p[1] == 1 && (string(p[4:8]) != "\xc0\x00\x02\x03" || binary.BigEndian.Uint16(p[8:]) != 443) {
					return
				}
				c.Write(binary.BigEndian.AppendUint16([]byte{5, 0, 0, 1, 127, 0, 0, 1}, uint16(relay.LocalAddr().(*net.UDPAddr).Port)))
				io.Copy(c, c)
			}()
		}
	}()
	go func() {
		p := make([]byte, 1024)
		n, a, e := relay.ReadFromUDP(p)
		if e == nil {
			relay.WriteToUDP(p[:n], a)
		}
	}()
	client := virtualClient(t, b)
	dst := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{192, 0, 2, 3}), Port: 443}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tcp, e := gonet.DialContextTCP(ctx, client, dst, ipv4.ProtocolNumber)
	if e != nil {
		t.Fatal(e)
	}
	defer tcp.Close()
	udp, e := gonet.DialUDP(client, nil, &dst, ipv4.ProtocolNumber)
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	for _, c := range []net.Conn{tcp, udp} {
		c.SetDeadline(time.Now().Add(4 * time.Second))
		if _, e = c.Write([]byte("test")); e != nil {
			t.Fatal(e)
		}
		p := make([]byte, 4)
		if _, e = io.ReadFull(c, p); e != nil || string(p) != "test" {
			t.Fatalf("%T relay failed %v", c, e)
		}
	}
}
