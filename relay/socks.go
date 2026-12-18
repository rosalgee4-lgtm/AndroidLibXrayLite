package relay

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"
)

const (
	socksVersion   = 5
	cmdConnect     = 1
	cmdUDPAssoc    = 3
	atypIPv4       = 1
	atypDomain     = 3
	atypIPv6       = 4
	replySucceeded = 0
	replyFailure   = 1
	replyRefused   = 5
	replyCmdUnsup  = 7
)

func (s *Server) handle(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(dialTimeout))
	if err := s.negotiate(conn); err != nil {
		return
	}
	var head [3]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil || head[0] != socksVersion {
		return
	}
	destination, err := readSocksAddr(conn)
	if err != nil {
		return
	}
	switch head[1] {
	case cmdConnect:
		upstream, err := s.out.DialTCP(s.ctx, destination)
		if err != nil {
			_ = writeReply(conn, replyRefused, nil)
			return
		}
		defer upstream.Close()
		if writeReply(conn, replySucceeded, nil) != nil {
			return
		}
		_ = conn.SetDeadline(time.Time{})
		pipe(conn, upstream)
	case cmdUDPAssoc:
		_ = conn.SetDeadline(time.Time{})
		s.associate(conn)
	default:
		_ = writeReply(conn, replyCmdUnsup, nil)
	}
}

func (s *Server) negotiate(conn net.Conn) error {
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil || head[0] != socksVersion {
		return errors.New("socks: bad greeting")
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}
	needAuth := s.cfg.SocksUser != "" || s.cfg.SocksPass != ""
	want := byte(0x00)
	if needAuth {
		want = 0x02
	}
	if !bytes.Contains(methods, []byte{want}) {
		_, _ = conn.Write([]byte{socksVersion, 0xff})
		return errors.New("socks: no acceptable method")
	}
	if _, err := conn.Write([]byte{socksVersion, want}); err != nil {
		return err
	}
	if !needAuth {
		return nil
	}
	var version [2]byte
	if _, err := io.ReadFull(conn, version[:]); err != nil {
		return err
	}
	user := make([]byte, version[1])
	if _, err := io.ReadFull(conn, user); err != nil {
		return err
	}
	var passLen [1]byte
	if _, err := io.ReadFull(conn, passLen[:]); err != nil {
		return err
	}
	pass := make([]byte, passLen[0])
	if _, err := io.ReadFull(conn, pass); err != nil {
		return err
	}
	ok := subtle.ConstantTimeCompare(user, []byte(s.cfg.SocksUser)) == 1 &&
		subtle.ConstantTimeCompare(pass, []byte(s.cfg.SocksPass)) == 1
	status := byte(0)
	if !ok {
		status = 1
	}
	if _, err := conn.Write([]byte{0x01, status}); err != nil || !ok {
		return errors.New("socks: authentication failed")
	}
	return nil
}

func readSocksAddr(r io.Reader) (string, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return "", err
	}
	var host string
	switch atyp[0] {
	case atypIPv4, atypIPv6:
		size := 4
		if atyp[0] == atypIPv6 {
			size = 16
		}
		ip := make([]byte, size)
		if _, err := io.ReadFull(r, ip); err != nil {
			return "", err
		}
		addr, _ := netip.AddrFromSlice(ip)
		host = addr.Unmap().String()
	case atypDomain:
		var size [1]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return "", err
		}
		name := make([]byte, size[0])
		if _, err := io.ReadFull(r, name); err != nil {
			return "", err
		}
		host = string(name)
	default:
		return "", errors.New("socks: bad address type")
	}
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port[:])))), nil
}

// appendSocksAddr writes a "host:port" in SOCKS5 form.
func appendSocksAddr(buf []byte, destination string) ([]byte, error) {
	host, portText, err := net.SplitHostPort(destination)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, err
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Is4() || addr.Is4In6() {
			ip := addr.Unmap().As4()
			buf = append(append(buf, atypIPv4), ip[:]...)
		} else {
			ip := addr.As16()
			buf = append(append(buf, atypIPv6), ip[:]...)
		}
	} else {
		if len(host) > 255 {
			return nil, errors.New("socks: domain too long")
		}
		buf = append(append(buf, atypDomain, byte(len(host))), host...)
	}
	return binary.BigEndian.AppendUint16(buf, uint16(port)), nil
}

func writeReply(conn net.Conn, code byte, bound net.Addr) error {
	reply := []byte{socksVersion, code, 0}
	if udp, ok := bound.(*net.UDPAddr); ok {
		var err error
		if reply, err = appendSocksAddr(reply, udp.String()); err != nil {
			return err
		}
	} else {
		reply = append(reply, atypIPv4, 0, 0, 0, 0, 0, 0)
	}
	_, err := conn.Write(reply)
	return err
}

// associate serves one UDP ASSOCIATE until its control connection closes.
func (s *Server) associate(control net.Conn) {
	if !s.cfg.UDP {
		_ = writeReply(control, replyCmdUnsup, nil)
		return
	}
	local, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_ = writeReply(control, replyFailure, nil)
		return
	}
	defer local.Close()
	remote, err := s.out.DialUDP(s.ctx)
	if err != nil {
		_ = writeReply(control, replyFailure, nil)
		return
	}
	defer remote.Close()
	if writeReply(control, replySucceeded, local.LocalAddr()) != nil {
		return
	}

	clientAddr := make(chan *net.UDPAddr, 1)
	go func() {
		// The control connection carries nothing more; its end ends the association.
		_, _ = io.Copy(io.Discard, control)
		_ = local.Close()
		_ = remote.Close()
	}()
	go func() {
		peer := <-clientAddr
		if peer == nil {
			return
		}
		buffer := make([]byte, 65535)
		for {
			n, source, err := remote.ReadFrom(buffer)
			if err != nil {
				_ = local.Close()
				return
			}
			packet, err := appendSocksAddr([]byte{0, 0, 0}, source)
			if err != nil {
				continue
			}
			if _, err := local.WriteToUDP(append(packet, buffer[:n]...), peer); err != nil {
				return
			}
		}
	}()

	buffer := make([]byte, 65535)
	var known *net.UDPAddr
	for {
		n, from, err := local.ReadFromUDP(buffer)
		if err != nil {
			if known == nil {
				close(clientAddr)
			}
			return
		}
		if known == nil {
			known = from
			clientAddr <- from
		} else if !from.IP.Equal(known.IP) || from.Port != known.Port {
			continue
		}
		// RSV(2) FRAG(1); fragmented datagrams are dropped as RFC 1928 allows.
		if n < 4 || buffer[2] != 0 {
			continue
		}
		reader := bytes.NewReader(buffer[3:n])
		destination, err := readSocksAddr(reader)
		if err != nil {
			continue
		}
		payload := buffer[n-reader.Len() : n]
		_, _ = remote.WriteTo(payload, destination)
	}
}
