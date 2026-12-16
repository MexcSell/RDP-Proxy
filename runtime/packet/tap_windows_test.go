package main

import (
	"bytes"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type tapReceiver struct {
	stack.NetworkDispatcher
	protocol tcpip.NetworkProtocolNumber
	packet   *stack.PacketBuffer
}

func (r *tapReceiver) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, packet *stack.PacketBuffer) {
	r.protocol = protocol
	r.packet = packet.IncRef()
}

func TestTapInjectIPv4(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		versionIHL, length, protocol byte
		accept                       bool
	}{
		{"TCP ACK", 0x45, 40, 6, true},
		{"UDP with padding", 0x45, 28, 17, true},
		{"IPv6", 0x60, 40, 6, false},
		{"ICMP", 0x45, 28, 1, false},
		{"invalid header", 0x44, 40, 6, false},
		{"truncated", 0x45, 41, 6, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ep := channel.New(8, 1500, "")
			defer ep.Close()
			r := &tapReceiver{}
			ep.Attach(r)
			p := make([]byte, 40)
			p[0], p[3], p[9], p[33] = tc.versionIHL, tc.length, tc.protocol, 0x10
			injectIPv4(ep, p)
			if r.packet == nil {
				if tc.accept {
					t.Fatal("packet was dropped")
				}
				return
			}
			defer r.packet.DecRef()
			if !tc.accept || r.protocol != ipv4.ProtocolNumber {
				t.Fatalf("unexpected dispatch to protocol %d", r.protocol)
			}
			want := bytes.Clone(p[:tc.length])
			clear(p) // The next TAP read reuses this memory while gVisor owns the packet.
			view := r.packet.ToView()
			defer view.Release()
			if !bytes.Equal(view.AsSlice(), want) {
				t.Fatalf("delivered %x, want %x", view.AsSlice(), want)
			}
		})
	}
}

// A local, transient duplex pipe exercises Windows overlapped I/O without a TAP
// driver. A pending read must never prevent the corresponding write.
func TestTapDuplex(t *testing.T) {
	id, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	path, err := windows.UTF16PtrFromString(`\\.\pipe\test-tap-` + id.String())
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateNamedPipe(path, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED, windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	peer, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(peer)
	event := func() windows.Handle {
		e, err := windows.CreateEvent(nil, 1, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { windows.CloseHandle(e) })
		return e
	}
	readEvent, writeEvent := event(), event()
	request, reply := []byte("request"), []byte("reply")
	done := make(chan error, 1)
	got := make([]byte, len(reply))
	go func() {
		_, err := transfer(h, readEvent, got, false)
		done <- err
	}()
	written := make(chan error, 1)
	go func() {
		_, err := transfer(h, writeEvent, request, true)
		written <- err
	}()
	select {
	case err := <-written:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("write blocked behind read")
	}
	in := make([]byte, len(request))
	var n uint32
	if err := windows.ReadFile(peer, in, &n, nil); err != nil || !bytes.Equal(in, request) {
		t.Fatalf("peer received %q: %v", in, err)
	}
	if err := windows.WriteFile(peer, reply, &n, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil || !bytes.Equal(got, reply) {
			t.Fatalf("received %q: %v", got, err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("read did not complete")
	}
}
