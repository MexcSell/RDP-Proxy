package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

type backend struct {
	TapGUID                string
	TapIndex               uint32
	Port                   int
	User, Password, Filter string
	UDP, BlockTCP          bool
	dns                    *http.Client
}

// Only the app's loopback SOCKS listener receives the temporary credentials.
func (b *backend) open(command byte, ip net.IP, port int) (net.Conn, int, error) {
	c, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(b.Port)), 5*time.Second)
	if err != nil {
		return nil, 0, err
	}
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	c.SetDeadline(time.Now().Add(25 * time.Second))
	exchange := func(msg []byte, n int) ([]byte, error) {
		if _, e := c.Write(msg); e != nil {
			return nil, e
		}
		a := make([]byte, n)
		_, e := io.ReadFull(c, a)
		return a, e
	}
	if a, e := exchange([]byte{5, 1, 2}, 2); e != nil || a[0] != 5 || a[1] != 2 {
		return nil, 0, errors.New("SOCKS method refused")
	}
	auth := append([]byte{1, byte(len(b.User))}, b.User...)
	auth = append(append(auth, byte(len(b.Password))), b.Password...)
	if a, e := exchange(auth, 2); e != nil || a[0] != 1 || a[1] != 0 {
		return nil, 0, errors.New("SOCKS login failed")
	}
	request := append([]byte{5, command, 0, 1}, ip.To4()...)
	a, e := exchange(binary.BigEndian.AppendUint16(request, uint16(port)), 10)
	if e != nil || a[0] != 5 || a[1] != 0 || a[3] != 1 {
		return nil, 0, errors.New("SOCKS connection refused")
	}
	c.SetDeadline(time.Time{})
	ok = true
	return c, int(binary.BigEndian.Uint16(a[8:])), nil
}

func (b *backend) setupDNS() {
	b.dns = &http.Client{Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			MaxConnsPerHost:   2,
			IdleConnTimeout:   90 * time.Second,
			TLSClientConfig:   &tls.Config{ServerName: "cloudflare-dns.com", MinVersion: tls.VersionTLS12},
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				c, _, err := b.open(1, net.IPv4(1, 1, 1, 1), 443)
				return c, err
			}}}
}

func (b *backend) resolve(query []byte) []byte {
	req, _ := http.NewRequest("POST", "https://cloudflare-dns.com/dns-query", bytes.NewReader(query))
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, e := b.dns.Do(req)
	if e != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}
	data, e := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if e != nil || len(data) < 12 || len(data) > 65535 {
		return nil
	}
	return data
}

func (b *backend) HandleTCP(c adapter.TCPConn) { go b.tcp(c) }
func (b *backend) tcp(c net.Conn) {
	defer c.Close()
	dst := c.LocalAddr().(*net.TCPAddr)
	if dst.Port == 53 {
		for {
			c.SetDeadline(time.Now().Add(30 * time.Second))
			var size uint16
			if binary.Read(c, binary.BigEndian, &size) != nil || size < 12 {
				return
			}
			q := make([]byte, size)
			if _, e := io.ReadFull(c, q); e != nil {
				return
			}
			a := b.resolve(q)
			if a == nil {
				return
			}
			if _, e := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...)); e != nil {
				return
			}
		}
	}
	if b.BlockTCP {
		return
	}
	remote, _, e := b.open(1, dst.IP, dst.Port)
	if e != nil {
		return
	}
	defer remote.Close()
	done := make(chan struct{})
	go func() { io.Copy(remote, c); remote.(*net.TCPConn).CloseWrite(); close(done) }()
	io.Copy(c, remote)
	if half, ok := c.(interface{ CloseWrite() error }); ok {
		half.CloseWrite()
	}
	select {
	case <-done:
	case <-time.After(15 * time.Second):
	}
}

func (b *backend) HandleUDP(c adapter.UDPConn) { go b.udp(c) }
func (b *backend) udp(c net.Conn) {
	defer c.Close()
	dst := c.LocalAddr().(*net.UDPAddr)
	p := make([]byte, 65535)
	if dst.Port == 53 {
		for {
			c.SetDeadline(time.Now().Add(30 * time.Second))
			n, e := c.Read(p)
			if e != nil || n < 12 {
				return
			}
			if a := b.resolve(p[:n]); a != nil {
				if _, e = c.Write(a); e != nil {
					return
				}
			}
		}
	}
	if !b.UDP {
		return
	}
	ctl, port, e := b.open(3, net.IPv4zero, 0)
	if e != nil {
		return
	}
	defer ctl.Close()
	relay, e := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if e != nil {
		return
	}
	defer relay.Close()
	header := append([]byte{0, 0, 0, 1}, dst.IP.To4()...)
	header = binary.BigEndian.AppendUint16(header, uint16(dst.Port))
	go func() {
		defer c.Close()
		q := make([]byte, 65535)
		for {
			n, e := relay.Read(q)
			if e != nil {
				return
			}
			if n >= 10 && bytes.Equal(q[:10], header) {
				c.SetReadDeadline(time.Now().Add(90 * time.Second))
				if _, e = c.Write(q[10:n]); e != nil {
					return
				}
			}
		}
	}()
	copy(p, header)
	for {
		c.SetReadDeadline(time.Now().Add(90 * time.Second))
		n, e := c.Read(p[10:])
		if e != nil {
			return
		}
		if _, e = relay.Write(p[:10+n]); e != nil {
			return
		}
	}
}
