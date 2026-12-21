package localproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

type Server struct {
	cfg        Config
	forwarder  *forwarder
	logger     *log.Logger
	timeout    time.Duration
	sem        chan struct{}
	ready      chan struct{}
	readyOnce  sync.Once
	addrMu     sync.Mutex
	boundAddr  string
	logMu      sync.Mutex
	lastLog    time.Time
	suppressed int
}

func NewServer(cfg Config, logger *log.Logger) (*Server, error) {
	normalized, err := cfg.normalized()
	if err != nil {
		return nil, err
	}

	fwd, err := newForwarder(normalized)
	if err != nil {
		return nil, err
	}

	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}

	return &Server{
		cfg:       normalized,
		forwarder: fwd,
		logger:    logger,
		timeout:   time.Duration(normalized.TimeoutMS) * time.Millisecond,
		sem:       make(chan struct{}, 256),
		ready:     make(chan struct{}),
	}, nil
}

func (s *Server) ListenAddr() string {
	return s.cfg.ListenAddr
}

func (s *Server) Ready() <-chan struct{} {
	return s.ready
}

func (s *Server) Addr() string {
	s.addrMu.Lock()
	defer s.addrMu.Unlock()
	return s.boundAddr
}

type boundListeners struct {
	pc  net.PacketConn
	ln  net.Listener
	udp *mdns.Server
	tcp *mdns.Server
}

func listenAddresses(addr string) []string {
	addrs := []string{addr}

	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "0" {
		return addrs
	}

	ip := net.ParseIP(host)
	if ip != nil && ip.To4() != nil && ip.IsLoopback() {
		addrs = append(addrs, net.JoinHostPort("::1", port))
	}

	return addrs
}

func (s *Server) Run(ctx context.Context) error {
	addresses := listenAddresses(s.cfg.ListenAddr)
	bound := make([]*boundListeners, 0, len(addresses))

	closeAll := func() {
		for _, item := range bound {
			if item.udp != nil {
				_ = item.udp.Shutdown()
			}

			if item.tcp != nil {
				_ = item.tcp.Shutdown()
			}

			_ = item.pc.Close()
			_ = item.ln.Close()
		}
	}

	for i, addr := range addresses {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			closeAll()
			return fmt.Errorf("could not listen for DNS over UDP on %s: %w. Another DNS application (for example AdGuard, YogaDNS or Internet Connection Sharing) may already be using port 53", addr, err)
		}

		listenAddr := addr
		if _, port, splitErr := net.SplitHostPort(addr); splitErr == nil && port == "0" {
			listenAddr = pc.LocalAddr().String()
		}

		ln, err := net.Listen("tcp", listenAddr)
		if err != nil {
			_ = pc.Close()
			closeAll()
			return fmt.Errorf("could not listen for DNS over TCP on %s: %w. Another DNS application (for example AdGuard, YogaDNS or Internet Connection Sharing) may already be using port 53", listenAddr, err)
		}

		if i == 0 {
			s.addrMu.Lock()
			s.boundAddr = listenAddr
			s.addrMu.Unlock()
		}

		bound = append(bound, &boundListeners{pc: pc, ln: ln})
	}

	total := len(bound) * 2
	started := make(chan struct{}, total)
	errCh := make(chan error, total)

	for _, item := range bound {
		item.udp = &mdns.Server{
			PacketConn:        item.pc,
			Handler:           s,
			UDPSize:           4096,
			NotifyStartedFunc: func() { started <- struct{}{} },
		}

		item.tcp = &mdns.Server{
			Listener:          item.ln,
			Handler:           s,
			UDPSize:           4096,
			NotifyStartedFunc: func() { started <- struct{}{} },
		}

		udpServer := item.udp
		tcpServer := item.tcp

		go func() {
			errCh <- udpServer.ActivateAndServe()
		}()

		go func() {
			errCh <- tcpServer.ActivateAndServe()
		}()
	}

	startedCount := 0
	for startedCount < total {
		select {
		case <-started:
			startedCount++
		case err := <-errCh:
			closeAll()
			if err != nil {
				return fmt.Errorf("DNS proxy listener stopped: %w", err)
			}
			return nil
		case <-ctx.Done():
			closeAll()
			return nil
		}
	}

	s.readyOnce.Do(func() {
		close(s.ready)
	})

	select {
	case <-ctx.Done():
		closeAll()
		waitForServers(errCh, total)
		return nil
	case err := <-errCh:
		closeAll()
		waitForServers(errCh, total-1)
		if err != nil {
			return fmt.Errorf("DNS proxy listener stopped: %w", err)
		}
		return nil
	}
}

func waitForServers(errCh <-chan error, count int) {
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()

	for i := 0; i < count; i++ {
		select {
		case <-errCh:
		case <-deadline.C:
			return
		}
	}
}

func (s *Server) ServeDNS(w mdns.ResponseWriter, req *mdns.Msg) {
	if req.Opcode != mdns.OpcodeQuery {
		s.replyRcode(w, req, mdns.RcodeRefused)
		return
	}

	if len(req.Question) == 0 {
		s.replyRcode(w, req, mdns.RcodeFormatError)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()

	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		s.replyRcode(w, req, mdns.RcodeServerFailure)
		return
	}

	wire, err := req.Pack()
	if err != nil {
		s.logf("could not encode a DNS query: %v", err)
		s.replyRcode(w, req, mdns.RcodeFormatError)
		return
	}

	answer, err := s.forwarder.exchange(ctx, wire)
	if err != nil {
		s.logf("DoH forward failed: %v", err)
		s.replyRcode(w, req, mdns.RcodeServerFailure)
		return
	}

	response := new(mdns.Msg)
	if err := response.Unpack(answer); err != nil {
		s.logf("could not decode a DoH answer: %v", err)
		s.replyRcode(w, req, mdns.RcodeServerFailure)
		return
	}

	response.Id = req.Id

	if strings.HasPrefix(w.LocalAddr().Network(), "udp") {
		size := mdns.MinMsgSize
		if opt := req.IsEdns0(); opt != nil && int(opt.UDPSize()) > size {
			size = int(opt.UDPSize())
		}

		response.Truncate(size)
	}

	if err := w.WriteMsg(response); err != nil {
		s.logf("could not write a DNS answer: %v", err)
	}
}

func (s *Server) replyRcode(w mdns.ResponseWriter, req *mdns.Msg, rcode int) {
	response := new(mdns.Msg)
	response.SetRcode(req, rcode)

	if err := w.WriteMsg(response); err != nil && !errors.Is(err, context.Canceled) {
		s.logf("could not write a DNS error response: %v", err)
	}
}

func (s *Server) logf(format string, args ...any) {
	s.logMu.Lock()
	defer s.logMu.Unlock()

	now := time.Now()
	if !s.lastLog.IsZero() && now.Sub(s.lastLog) < 5*time.Second {
		s.suppressed++
		return
	}

	if s.suppressed > 0 {
		s.logger.Printf("suppressed %d similar errors", s.suppressed)
		s.suppressed = 0
	}

	s.lastLog = now
	s.logger.Printf(format, args...)
}

func Probe(ctx context.Context, addr string) error {
	client := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	msg := new(mdns.Msg)
	msg.SetQuestion("example.com.", mdns.TypeA)

	resp, _, err := client.ExchangeContext(ctx, msg, addr)
	if err != nil {
		return err
	}

	if resp == nil {
		return errors.New("empty DNS response")
	}

	return nil
}
