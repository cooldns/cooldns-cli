package localproxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func startTestServer(t *testing.T, cfg Config) (*Server, context.CancelFunc, <-chan error) {
	t.Helper()

	server, err := NewServer(cfg, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- server.Run(ctx)
	}()

	select {
	case <-server.Ready():
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatalf("server did not become ready")
	}

	return server, cancel, done
}

func stopTestServer(t *testing.T, cancel context.CancelFunc, done <-chan error) {
	t.Helper()
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("server stopped with error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("server did not stop")
	}
}

func mockDoHServer(t *testing.T, answer func(*mdns.Msg) *mdns.Msg) *httptest.Server {
	t.Helper()

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("unexpected method %s", r.Method)
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}

		req := new(mdns.Msg)
		if err := req.Unpack(body); err != nil {
			t.Errorf("unpack query: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}

		resp := new(mdns.Msg)
		resp.SetReply(req)
		if answer != nil {
			resp = answer(resp)
		}

		wire, err := resp.Pack()
		if err != nil {
			t.Errorf("pack response: %v", err)
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
}

func TestServerForwardsUDPAndTCP(t *testing.T) {
	upstreamCalls := 0
	server := mockDoHServer(t, func(resp *mdns.Msg) *mdns.Msg {
		upstreamCalls++
		resp.Answer = append(resp.Answer, &mdns.A{
			Hdr: mdns.RR_Header{Name: resp.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
			A:   net.ParseIP("203.0.113.7"),
		})
		return resp
	})
	defer server.Close()

	proxy, cancel, done := startTestServer(t, Config{
		DoHURL:     server.URL + "/dns-query",
		DoHIP:      "127.0.0.1",
		ListenAddr: "127.0.0.1:0",
	})
	defer stopTestServer(t, cancel, done)

	addr := proxy.Addr()
	if addr == "" {
		t.Fatalf("server has no bound address")
	}

	for _, network := range []string{"udp", "tcp"} {
		client := &mdns.Client{Net: network, Timeout: 2 * time.Second}
		query := new(mdns.Msg)
		query.SetQuestion("example.com.", mdns.TypeA)

		resp, _, err := client.Exchange(query, addr)
		if err != nil {
			t.Fatalf("%s exchange: %v", network, err)
		}

		if resp.Rcode != mdns.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("unexpected %s response: %+v", network, resp)
		}

		record, ok := resp.Answer[0].(*mdns.A)
		if !ok || record.A.String() != "203.0.113.7" {
			t.Fatalf("unexpected %s answer: %+v", network, resp.Answer)
		}

		if resp.Id != query.Id {
			t.Fatalf("%s response ID mismatch: got %d want %d", network, resp.Id, query.Id)
		}
	}

	if upstreamCalls != 2 {
		t.Fatalf("expected 2 upstream calls, got %d", upstreamCalls)
	}

	if err := Probe(context.Background(), addr); err != nil {
		t.Fatalf("Probe: %v", err)
	}
}

func TestServerReturnsServfailOnUpstreamError(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
	}))
	defer upstream.Close()

	proxy, cancel, done := startTestServer(t, Config{
		DoHURL:     upstream.URL + "/dns-query",
		DoHIP:      "127.0.0.1",
		ListenAddr: "127.0.0.1:0",
	})
	defer stopTestServer(t, cancel, done)

	client := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	query := new(mdns.Msg)
	query.SetQuestion("example.com.", mdns.TypeA)

	resp, _, err := client.Exchange(query, proxy.Addr())
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	if resp.Rcode != mdns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL, got %s", mdns.RcodeToString[resp.Rcode])
	}
}

func TestServerTruncatesLargeUDPResponses(t *testing.T) {
	upstream := mockDoHServer(t, func(resp *mdns.Msg) *mdns.Msg {
		for i := 0; i < 40; i++ {
			resp.Answer = append(resp.Answer, &mdns.TXT{
				Hdr: mdns.RR_Header{Name: resp.Question[0].Name, Rrtype: mdns.TypeTXT, Class: mdns.ClassINET, Ttl: 60},
				Txt: []string{strings.Repeat("a", 100)},
			})
		}
		return resp
	})
	defer upstream.Close()

	proxy, cancel, done := startTestServer(t, Config{
		DoHURL:     upstream.URL + "/dns-query",
		DoHIP:      "127.0.0.1",
		ListenAddr: "127.0.0.1:0",
	})
	defer stopTestServer(t, cancel, done)

	udpClient := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	query := new(mdns.Msg)
	query.SetQuestion("large.example.com.", mdns.TypeTXT)

	udpResp, _, err := udpClient.Exchange(query, proxy.Addr())
	if err != nil {
		t.Fatalf("udp exchange: %v", err)
	}

	if !udpResp.Truncated {
		t.Fatalf("expected the UDP response to be truncated")
	}

	tcpClient := &mdns.Client{Net: "tcp", Timeout: 2 * time.Second}
	tcpResp, _, err := tcpClient.Exchange(query, proxy.Addr())
	if err != nil {
		t.Fatalf("tcp exchange: %v", err)
	}

	if tcpResp.Truncated || len(tcpResp.Answer) != 40 {
		t.Fatalf("expected the full TCP response, got truncated=%v answers=%d", tcpResp.Truncated, len(tcpResp.Answer))
	}
}

func TestConfigValidation(t *testing.T) {
	cases := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{
			name:    "missing url",
			cfg:     Config{},
			wantErr: "doh_url is required",
		},
		{
			name:    "http remote url",
			cfg:     Config{DoHURL: "http://example.com/dns-query"},
			wantErr: "must use https",
		},
		{
			name:    "invalid doh ip",
			cfg:     Config{DoHURL: "https://example.com/dns-query", DoHIP: "not-an-ip"},
			wantErr: "doh_ip",
		},
		{
			name:    "wildcard listen",
			cfg:     Config{DoHURL: "https://example.com/dns-query", ListenAddr: "0.0.0.0:53"},
			wantErr: "loopback",
		},
		{
			name:    "remote listen",
			cfg:     Config{DoHURL: "https://example.com/dns-query", ListenAddr: "192.168.1.5:53"},
			wantErr: "loopback",
		},
		{
			name:    "invalid port",
			cfg:     Config{DoHURL: "https://example.com/dns-query", ListenAddr: "127.0.0.1:domain"},
			wantErr: "numeric port",
		},
		{
			name:    "invalid bootstrap",
			cfg:     Config{DoHURL: "https://example.com/dns-query", BootstrapDNS: []string{"1.1.1.1"}},
			wantErr: "bootstrap_dns",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewServer(tc.cfg, nil)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestConfigDefaults(t *testing.T) {
	cfg, err := (Config{DoHURL: "https://in.dns.cooldns.one/dns-query/027heq"}).normalized()
	if err != nil {
		t.Fatalf("normalized: %v", err)
	}

	if cfg.ListenAddr != DefaultListenAddr {
		t.Fatalf("unexpected listen address %q", cfg.ListenAddr)
	}

	if len(cfg.BootstrapDNS) != 2 || cfg.BootstrapDNS[0] != "1.1.1.1:53" {
		t.Fatalf("unexpected bootstrap servers %+v", cfg.BootstrapDNS)
	}

	if cfg.TimeoutMS != int(DefaultTimeout/time.Millisecond) {
		t.Fatalf("unexpected timeout %d", cfg.TimeoutMS)
	}
}
