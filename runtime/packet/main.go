package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
)

type address struct {
	Timestamp       int64
	Flags, Reserved uint32
	Network         uint64
	Padding         [56]byte
}

type tuple struct{ src, dst, ports uint32 }
type sessions map[tuple]time.Time

// Leave pre-existing TCP connections and replies to inbound connections alone.
func (s sessions) intercept(p []byte, now time.Time) bool {
	if len(p) < 20 || p[0]>>4 != 4 {
		return false
	}
	if p[9] == 17 {
		return true
	}
	offset := int(p[0]&15) * 4
	if p[9] != 6 || offset < 20 || len(p) < offset+20 {
		return false
	}
	k := tuple{binary.BigEndian.Uint32(p[12:]), binary.BigEndian.Uint32(p[16:]), binary.BigEndian.Uint32(p[offset:])}
	flags := p[offset+13]
	if _, ok := s[k]; !ok && flags&0x12 != 2 {
		return false
	}
	if flags&4 != 0 {
		delete(s, k)
	} else {
		s[k] = now
	}
	return true
}

// Keep the Windows route table intact. Windows can still choose the TAP
// interface for some destinations. Only capture the other interfaces here.
func captureRule(b *backend) (string, error) {
	if b.Filter == "" {
		return "", fmt.Errorf("missing packet filter")
	}
	if b.TapGUID == "" && b.TapIndex == 0 {
		return b.Filter, nil
	}
	if _, err := windows.GUIDFromString(b.TapGUID); err != nil || b.TapIndex == 0 {
		return "", fmt.Errorf("invalid TAP identity")
	}
	return fmt.Sprintf("(%s) and (ipv6 or ifIdx != %d)", b.Filter, b.TapIndex), nil
}

// Compile once, including the original eligibility rule for native TAP frames.
func compileFilter(dll *windows.DLL, rule string) *byte {
	source, err := windows.BytePtrFromString(rule)
	if err != nil {
		log.Fatal(err)
	}
	object := make([]byte, 65536)
	var pos uint32
	ok, _, _ := dll.MustFindProc("WinDivertHelperCompileFilter").Call(uintptr(unsafe.Pointer(source)), 0,
		uintptr(unsafe.Pointer(&object[0])), uintptr(len(object)), 0, uintptr(unsafe.Pointer(&pos)))
	if ok == 0 {
		log.Fatalf("Invalid routing filter at %d", pos)
	}
	return &object[0]
}

func main() {
	log.SetFlags(0)
	var b backend
	if err := json.NewDecoder(os.Stdin).Decode(&b); err != nil {
		log.Fatal(err)
	}
	check := len(os.Args) == 2 && os.Args[1] == "check"
	rule, err := captureRule(&b)
	if err != nil {
		log.Fatal(err)
	}
	path, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	dll, err := windows.LoadDLL(filepath.Join(filepath.Dir(path), "WinDivert.dll"))
	if err != nil {
		log.Fatal(err)
	}
	filter := compileFilter(dll, rule)
	var tapRule *byte
	if b.TapGUID != "" {
		tapRule = compileFilter(dll, b.Filter)
	}
	if check {
		fmt.Println("valid")
		return
	}
	if b.Port < 1 || b.User == "" || b.Password == "" {
		log.Fatal("Missing local proxy")
	}
	b.setupDNS()
	// Establish the shared HTTPS connection before Windows starts sending DNS
	// packets. Only query the DNS root, never an application hostname.
	rootNS := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1}
	reply := b.resolve(rootNS)
	if len(reply) < 12 || reply[2]&128 == 0 || reply[3]&15 != 0 {
		log.Fatal("Encrypted DNS through the proxy failed. Windows routing was left unchanged.")
	}
	ep := channel.New(2048, 1500, "")
	st, err := core.CreateStack(&core.Config{LinkEndpoint: ep, TransportHandler: &b})
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()
	if tapRule != nil {
		// Separate TCP/IP stacks keep TAP replies on the same interface and
		// share the local SOCKS credentials, DNS connection pool and policy.
		tapEP := channel.New(2048, 1500, "")
		tapStack, err := core.CreateStack(&core.Config{LinkEndpoint: tapEP, TransportHandler: &b})
		if err != nil {
			log.Fatal(err)
		}
		defer tapStack.Close()
		eval := dll.MustFindProc("WinDivertHelperEvalFilter")
		eligible := func(p []byte) bool {
			// WINDIVERT_ADDRESS.Outbound and the TAP interface index.
			a := address{Flags: 1 << 17, Network: uint64(b.TapIndex)}
			ok, _, _ := eval.Call(uintptr(unsafe.Pointer(tapRule)), uintptr(unsafe.Pointer(&p[0])),
				uintptr(len(p)), uintptr(unsafe.Pointer(&a)))
			return ok != 0
		}
		opened := make(chan struct{})
		go func() {
			if err := runTap(b.TapGUID, b.TapIndex, tapEP, eligible, opened); err != nil {
				log.Fatal(err)
			}
		}()
		<-opened
	}
	recv := dll.MustFindProc("WinDivertRecv")
	send := dll.MustFindProc("WinDivertSend")
	sums := dll.MustFindProc("WinDivertHelperCalcChecksums")
	h, _, err := dll.MustFindProc("WinDivertOpen").Call(uintptr(unsafe.Pointer(filter)), 0, 0, 0)
	if h == ^uintptr(0) {
		log.Fatalf("Cannot open WinDivert: %v", err)
	}
	defer dll.MustFindProc("WinDivertClose").Call(h)
	var links sync.Map
	transmit := func(p []byte, a *address) {
		ok, _, err := send.Call(h, uintptr(unsafe.Pointer(&p[0])), uintptr(len(p)), 0, uintptr(unsafe.Pointer(a)))
		if ok == 0 {
			log.Fatalf("Packet delivery failed: %v", err)
		}
	}
	go func() {
		for {
			pkt := ep.ReadContext(context.Background())
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			pkt.DecRef()
			p := view.AsSlice()
			if len(p) >= 20 {
				if idx, ok := links.Load(binary.BigEndian.Uint32(p[16:])); ok {
					a := address{Network: idx.(uint64)}
					sums.Call(uintptr(unsafe.Pointer(&p[0])), uintptr(len(p)), uintptr(unsafe.Pointer(&a)), 0)
					transmit(p, &a)
				}
			}
			view.Release()
		}
	}()
	flows := make(sessions)
	next := time.Now().Add(time.Minute)
	p := make([]byte, 65535)
	fmt.Println("ready")
	for {
		var a address
		var n uint32
		ok, _, err := recv.Call(h, uintptr(unsafe.Pointer(&p[0])), uintptr(len(p)), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&a)))
		if ok == 0 {
			log.Fatalf("Packet capture failed: %v", err)
		}
		if n < 20 || p[0]>>4 != 4 {
			continue
		} // Unsupported new IPv6 flows stay blocked.
		now := time.Now()
		if now.After(next) {
			for k, last := range flows {
				if now.Sub(last) > 24*time.Hour {
					delete(flows, k)
				}
			}
			next = now.Add(time.Minute)
		}
		if !flows.intercept(p[:n], now) {
			transmit(p[:n], &a)
			continue
		}
		source := binary.BigEndian.Uint32(p[12:])
		if prev, found := links.Load(source); !found || prev != a.Network {
			links.Store(source, a.Network)
		}
		sums.Call(uintptr(unsafe.Pointer(&p[0])), uintptr(n), uintptr(unsafe.Pointer(&a)), 0)
		injectIPv4(ep, p[:n])
	}
}
