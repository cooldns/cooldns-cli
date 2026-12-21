package localproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	mdns "github.com/miekg/dns"
)

type forwarder struct {
	url       string
	host      string
	port      string
	ip        string
	bootstrap []string
	timeout   time.Duration
	client    *http.Client
}

func newForwarder(cfg Config) (*forwarder, error) {
	parsed, err := url.Parse(cfg.DoHURL)
	if err != nil {
		return nil, err
	}

	port := parsed.Port()
	if port == "" {
		if parsed.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	timeout := time.Duration(cfg.TimeoutMS) * time.Millisecond

	f := &forwarder{
		url:       cfg.DoHURL,
		host:      parsed.Hostname(),
		port:      port,
		ip:        cfg.DoHIP,
		bootstrap: cfg.BootstrapDNS,
		timeout:   timeout,
	}

	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           f.dialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: time.Second,
	}

	f.client = &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}

	return f, nil
}

func (f *forwarder) dialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}

	if f.ip != "" {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(f.ip, f.port))
		if err == nil {
			return conn, nil
		}
	} else if ip := net.ParseIP(f.host); ip != nil {
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), f.port))
	}

	addresses, err := f.resolveHost(ctx)
	if err != nil {
		return nil, err
	}

	var lastErr error

	for _, address := range addresses {
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(address, f.port))
		if dialErr == nil {
			return conn, nil
		}

		lastErr = dialErr
	}

	if lastErr == nil {
		lastErr = errors.New("no address was available for the DoH server")
	}

	return nil, lastErr
}

func (f *forwarder) resolveHost(ctx context.Context) ([]string, error) {
	if ip := net.ParseIP(f.host); ip != nil {
		return []string{ip.String()}, nil
	}

	var lastErr error

	for _, server := range f.bootstrap {
		queryCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		client := &mdns.Client{Net: "udp", Timeout: 3 * time.Second}
		msg := new(mdns.Msg)
		msg.SetQuestion(mdns.Fqdn(f.host), mdns.TypeA)

		resp, _, err := client.ExchangeContext(queryCtx, msg, server)
		cancel()

		if err != nil || resp == nil {
			if err != nil {
				lastErr = err
			} else {
				lastErr = errors.New("empty bootstrap DNS response")
			}

			continue
		}

		addresses := make([]string, 0, len(resp.Answer))
		for _, answer := range resp.Answer {
			if record, ok := answer.(*mdns.A); ok && record.A != nil {
				addresses = append(addresses, record.A.String())
			}
		}

		if len(addresses) > 0 {
			return addresses, nil
		}
	}

	if lastErr == nil {
		lastErr = errors.New("the DoH hostname returned no A records")
	}

	return nil, fmt.Errorf("could not resolve the DoH hostname: %w", lastErr)
}

func (f *forwarder) exchange(ctx context.Context, wire []byte) ([]byte, error) {
	if len(wire) < 12 || len(wire) > mdns.MaxMsgSize {
		return nil, errors.New("invalid DNS query size")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.url, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := f.client.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			return nil, fmt.Errorf("DoH request failed: %v", urlErr.Err)
		}

		return nil, fmt.Errorf("DoH request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("DoH server returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, mdns.MaxMsgSize+1))
	if err != nil {
		return nil, fmt.Errorf("could not read the DoH answer: %w", err)
	}

	if len(body) > mdns.MaxMsgSize {
		return nil, errors.New("the DoH answer is too large")
	}

	if len(body) < 12 {
		return nil, errors.New("the DoH answer is too short")
	}

	return body, nil
}
