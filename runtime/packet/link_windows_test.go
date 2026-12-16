package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
)

// The filter helpers operate on byte slices only. Do not call WinDivertOpen.
func TestCaptureRules(t *testing.T) {
	path, err := filepath.Abs("WinDivert.dll")
	if err != nil {
		t.Fatal(err)
	}
	dll, err := windows.LoadDLL(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dll.Release()
	eval := dll.MustFindProc("WinDivertHelperEvalFilter")
	b := backend{Filter: "outbound and !loopback and ip and udp and udp.DstPort == 53"}
	rule, err := captureRule(&b)
	if err != nil || rule != b.Filter {
		t.Fatal("packet-only filter changed", err)
	}
	b.TapGUID = "{6c587cf5-ad66-4732-aab1-2de205bcd033}"
	if _, err := captureRule(&b); err == nil {
		t.Fatal("missing TAP index accepted")
	}
	b.TapIndex = 57
	rule, err = captureRule(&b)
	if err != nil {
		t.Fatal(err)
	}
	object, original := compileFilter(dll, rule), compileFilter(dll, b.Filter)
	p := []byte{0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 198, 19, 255, 1, 198, 19, 255, 2, 0x90, 0, 0, 53, 0, 8, 0, 0}
	matches := func(f *byte, idx uint32) bool {
		a := address{Flags: 1 << 17, Network: uint64(idx)}
		ok, _, _ := eval.Call(uintptr(unsafe.Pointer(f)), uintptr(unsafe.Pointer(&p[0])), uintptr(len(p)), uintptr(unsafe.Pointer(&a)))
		return ok != 0
	}
	if matches(object, 57) || !matches(object, 58) || !matches(original, 57) {
		t.Fatal("TAP and packet paths overlap or leave a gap")
	}
	p[23] = 80
	if matches(object, 58) || matches(original, 57) {
		t.Fatal("ineligible datagram accepted")
	}
}

func TestEthernetPeer(t *testing.T) {
	link, err := newTapLink(net.HardwareAddr{0, 255, 17, 34, 51, 68})
	if err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, header.EthernetMinimumSize+header.ARPSize)
	copy(frame[6:], link.host[:])
	binary.BigEndian.PutUint16(frame[12:], uint16(header.ARPProtocolNumber))
	request := header.ARP(frame[14:])
	request.SetIPv4OverEthernet()
	request.SetOp(header.ARPRequest)
	copy(request.HardwareAddressSender(), link.host[:])
	copy(request.ProtocolAddressSender(), []byte{198, 19, 255, 1})
	copy(request.ProtocolAddressTarget(), []byte{198, 19, 255, 2})
	for i := 0; i < len(frame); i++ {
		if link.receive(frame[:i], nil, nil) != nil {
			t.Fatal("accepted a short frame")
		}
	}
	reply := link.receive(frame, nil, nil)
	if len(reply) != len(frame) || !bytes.Equal(reply[:6], link.host[:]) || !bytes.Equal(reply[6:12], link.peer[:]) {
		t.Fatal("peer addresses do not match")
	}
	a := header.ARP(reply[14:])
	if !a.IsValid() || a.Op() != header.ARPReply || !bytes.Equal(a.ProtocolAddressSender(), request.ProtocolAddressTarget()) {
		t.Fatal("invalid TAP peer reply")
	}
	request.ProtocolAddressTarget()[3] = 3
	if link.receive(frame, nil, nil) != nil {
		t.Fatal("unexpected reply for an unrelated destination")
	}
	copy(request.ProtocolAddressSender(), []byte{169, 254, 111, 12})
	copy(request.ProtocolAddressTarget(), []byte{169, 254, 254, 1})
	if link.receive(frame, nil, nil) == nil {
		t.Fatal("link-local addressing unavailable")
	}
	frame[6] ^= 2
	if link.receive(frame, nil, nil) != nil {
		t.Fatal("unexpected reply for a foreign sender")
	}
}

func TestEthernetPolicy(t *testing.T) {
	link, err := newTapLink(net.HardwareAddr{0, 255, 17, 34, 51, 68})
	if err != nil {
		t.Fatal(err)
	}
	ep := channel.New(8, 1500, "")
	defer ep.Close()
	receiver := &tapReceiver{}
	ep.Attach(receiver)
	frame := make([]byte, 14+28)
	copy(frame, link.peer[:])
	copy(frame[6:], link.host[:])
	binary.BigEndian.PutUint16(frame[12:], uint16(header.IPv4ProtocolNumber))
	frame[14], frame[17], frame[23] = 0x45, 28, 17
	link.receive(frame, ep, func([]byte) bool { return false })
	if receiver.packet != nil {
		t.Fatal("policy was ignored")
	}
	link.receive(frame, ep, func(p []byte) bool { return bytes.Equal(p, frame[14:]) })
	if receiver.packet == nil {
		t.Fatal("eligible packet was lost")
	}
	receiver.packet.DecRef()
}
