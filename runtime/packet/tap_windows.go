package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"runtime"

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// The Windows TAP device is persistent. This process only holds an exclusive
// handle for one session. The driver disconnects media when the handle closes.
const tapSetMedia = 0x220018

func tapControl(h windows.Handle, code uint32, in []byte) error {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(event)
	op := windows.Overlapped{HEvent: event}
	var n uint32
	out := make([]byte, len(in))
	err = windows.DeviceIoControl(h, code, &in[0], uint32(len(in)), &out[0], uint32(len(out)), &n, &op)
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		err = windows.GetOverlappedResult(h, &op, &n, true)
	}
	runtime.KeepAlive(in)
	runtime.KeepAlive(out)
	return err
}

func openTap(id string) (windows.Handle, error) {
	guid, err := windows.GUIDFromString(id)
	if err != nil {
		return windows.InvalidHandle, err
	}
	name := "\\\\.\\Global\\" + guid.String() + ".tap"
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return windows.InvalidHandle, err
	}
	h, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED|windows.FILE_ATTRIBUTE_SYSTEM, 0)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("open dedicated TAP device: %w", err)
	}
	// Signal carrier only for the lifetime of the open handle. Keep native
	// Ethernet framing and all Windows interface properties as found.
	if err = tapControl(h, tapSetMedia, []byte{1, 0, 0, 0}); err != nil {
		windows.CloseHandle(h)
		return windows.InvalidHandle, fmt.Errorf("open TAP link: %w", err)
	}
	return h, nil
}

// Read and write may both be outstanding. Go's regular file wrapper can
// serialize them on Windows, which would stall responses behind an idle read.
func transfer(h, event windows.Handle, p []byte, write bool) (uint32, error) {
	if err := windows.ResetEvent(event); err != nil {
		return 0, err
	}
	op := windows.Overlapped{HEvent: event}
	var n uint32
	var err error
	if write {
		err = windows.WriteFile(h, p, &n, &op)
	} else {
		err = windows.ReadFile(h, p, &n, &op)
	}
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		err = windows.GetOverlappedResult(h, &op, &n, true)
	}
	runtime.KeepAlive(p)
	return n, err
}

func injectIPv4(ep *channel.Endpoint, p []byte) {
	ip := header.IPv4(p)
	if !ip.IsValid(len(p)) {
		return
	}
	if proto := ip.TransportProtocol(); proto != header.TCPProtocolNumber && proto != header.UDPProtocolNumber {
		return
	}
	// MakeWithData copies the datagram into gVisor-owned storage, so the
	// next TAP read can immediately reuse p. Ignore any Ethernet padding.
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p[:ip.TotalLength()])})
	ep.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
}

// Frames are exchanged only with the local Windows endpoint on the
// dedicated TAP. There is no bridge to any physical or VPN interface.
type tapLink struct {
	host, peer [6]byte
}

func newTapLink(mac net.HardwareAddr) (tapLink, error) {
	if len(mac) != 6 || mac[0]&1 != 0 {
		return tapLink{}, errors.New("invalid TAP hardware address")
	}
	link := tapLink{host: [6]byte(mac), peer: [6]byte(mac)}
	link.peer[2]++ // Same peer MAC as TAP-Windows6 point-to-point mode.
	return link, nil
}

func (l tapLink) replyHeader(frame []byte, proto uint16) {
	copy(frame, l.host[:])
	copy(frame[6:], l.peer[:])
	binary.BigEndian.PutUint16(frame[12:], proto)
}

// Answer only for the local peer, never for arbitrary network destinations.
// Support the original dedicated /30 and Windows link-local autoconfiguration.
func (l tapLink) peerReply(payload []byte) []byte {
	req := header.ARP(payload)
	if !req.IsValid() || req.Op() != header.ARPRequest || !bytes.Equal(req.HardwareAddressSender(), l.host[:]) {
		return nil
	}
	src := [4]byte(req.ProtocolAddressSender())
	dst := [4]byte(req.ProtocolAddressTarget())
	dedicated := src == [4]byte{198, 19, 255, 1} && dst == [4]byte{198, 19, 255, 2}
	local := src[0] == 169 && src[1] == 254 && dst == [4]byte{169, 254, 254, 1} && src != dst
	if !dedicated && !local {
		return nil
	}
	reply := make([]byte, header.EthernetMinimumSize+header.ARPSize)
	l.replyHeader(reply, uint16(header.ARPProtocolNumber))
	a := header.ARP(reply[header.EthernetMinimumSize:])
	a.SetIPv4OverEthernet()
	a.SetOp(header.ARPReply)
	copy(a.HardwareAddressSender(), l.peer[:])
	copy(a.ProtocolAddressSender(), dst[:])
	copy(a.HardwareAddressTarget(), l.host[:])
	copy(a.ProtocolAddressTarget(), src[:])
	return reply
}

func (l tapLink) receive(frame []byte, ep *channel.Endpoint, eligible func([]byte) bool) []byte {
	if len(frame) < header.EthernetMinimumSize || !bytes.Equal(frame[6:12], l.host[:]) {
		return nil
	}
	payload := frame[header.EthernetMinimumSize:]
	switch binary.BigEndian.Uint16(frame[12:14]) {
	case uint16(header.ARPProtocolNumber):
		return l.peerReply(payload)
	case uint16(header.IPv4ProtocolNumber):
		if bytes.Equal(frame[:6], l.peer[:]) && len(payload) >= header.IPv4MinimumSize && eligible(payload) {
			injectIPv4(ep, payload)
		}
	}
	return nil
}

func runTap(id string, index uint32, ep *channel.Endpoint, eligible func([]byte) bool, opened chan<- struct{}) error {
	device, err := net.InterfaceByIndex(int(index))
	if err != nil {
		return fmt.Errorf("find dedicated TAP interface: %w", err)
	}
	link, err := newTapLink(device.HardwareAddr)
	if err != nil {
		return err
	}
	file, err := openTap(id)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(file)
	readEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(readEvent)
	writeEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		defer windows.CloseHandle(writeEvent)
		frame := make([]byte, 65535+header.EthernetMinimumSize)
		link.replyHeader(frame, uint16(header.IPv4ProtocolNumber))
		for {
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			pkt.DecRef()
			expected := header.EthernetMinimumSize + len(view.AsSlice())
			copy(frame[header.EthernetMinimumSize:], view.AsSlice())
			view.Release()
			n, writeErr := transfer(file, writeEvent, frame[:expected], true)
			if writeErr != nil || int(n) != expected {
				log.Fatalf("TAP write returned %d/%d bytes: %v", n, expected, writeErr)
			}
		}
	}()
	close(opened)
	p := make([]byte, 65535)
	for {
		n, err := transfer(file, readEvent, p, false)
		if err != nil {
			return fmt.Errorf("read TAP: %w", err)
		}
		if reply := link.receive(p[:n], ep, eligible); reply != nil {
			// The preceding read completed. Reuse its event for a link reply
			// independently of the background IP writer.
			written, err := transfer(file, readEvent, reply, true)
			if err != nil || int(written) != len(reply) {
				return fmt.Errorf("TAP link reply returned %d/%d bytes: %v", written, len(reply), err)
			}
		}
	}
}
