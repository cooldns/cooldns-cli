package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

const (
	TypeA    uint16 = mdns.TypeA
	TypeAAAA uint16 = mdns.TypeAAAA
)

var domainPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

type Result struct {
	Domain    string   `json:"domain"`
	Qtype     string   `json:"qtype"`
	Action    string   `json:"action"`
	Rcode     string   `json:"rcode"`
	Answers   []string `json:"answers,omitempty"`
	LatencyMS float64  `json:"latency_ms"`
}

func ParseType(value string) (uint16, string, error) {
	name := strings.ToUpper(strings.TrimSpace(value))

	if name == "" {
		name = "A"
	}

	code, ok := mdns.StringToType[name]
	if !ok {
		return 0, "", fmt.Errorf("unsupported query type %q (try A, AAAA, CNAME, MX or TXT)", value)
	}

	return code, name, nil
}

func NormalizeDomain(input string) (string, error) {
	value := strings.TrimSpace(input)

	if value == "" {
		return "", fmt.Errorf("domain is required")
	}

	if strings.Contains(value, "://") {
		parsed, err := url.Parse(value)
		if err != nil || parsed.Hostname() == "" {
			return "", fmt.Errorf("invalid domain name %q", input)
		}

		value = parsed.Hostname()
	}

	value = strings.TrimSuffix(strings.ToLower(value), ".")

	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}

	if value == "" || len(value) > 253 || !domainPattern.MatchString(value) {
		return "", fmt.Errorf("invalid domain name %q", input)
	}

	if _, ok := mdns.IsDomainName(value); !ok {
		return "", fmt.Errorf("invalid domain name %q", input)
	}

	return value, nil
}

func QueryDoH(ctx context.Context, dohURL, domain string, qtype uint16) (*Result, error) {
	req := new(mdns.Msg)
	req.SetQuestion(mdns.Fqdn(domain), qtype)

	packed, err := req.Pack()
	if err != nil {
		return nil, err
	}

	start := time.Now()

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, dohURL, bytes.NewReader(packed))
	if err != nil {
		return nil, err
	}

	httpReq.Header.Set("Content-Type", "application/dns-message")
	httpReq.Header.Set("Accept", "application/dns-message")

	client := &http.Client{Timeout: 10 * time.Second}

	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("DoH request failed: %w", err)
	}

	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, err
	}

	latency := time.Since(start)

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH request failed with status %d", resp.StatusCode)
	}

	msg := new(mdns.Msg)
	if err := msg.Unpack(body); err != nil {
		return nil, fmt.Errorf("could not decode the DoH answer: %w", err)
	}

	result := classify(msg, domain, qtype)
	result.LatencyMS = roundMillis(latency)

	return result, nil
}

func QueryDoT(ctx context.Context, host, domain string, qtype uint16) (*Result, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, fmt.Errorf("this profile has no DoT hostname")
	}

	req := new(mdns.Msg)
	req.SetQuestion(mdns.Fqdn(domain), qtype)

	client := &mdns.Client{
		Net:     "tcp-tls",
		Timeout: 10 * time.Second,
		TLSConfig: &tls.Config{
			ServerName: host,
		},
	}

	start := time.Now()
	resp, _, err := client.ExchangeContext(ctx, req, net.JoinHostPort(host, "853"))
	if err != nil {
		return nil, fmt.Errorf("DoT request failed: %w", err)
	}

	latency := time.Since(start)
	result := classify(resp, domain, qtype)
	result.LatencyMS = roundMillis(latency)

	return result, nil
}

func classify(msg *mdns.Msg, domain string, qtype uint16) *Result {
	rcode := mdns.RcodeToString[msg.Rcode]
	if rcode == "" {
		rcode = fmt.Sprintf("RCODE %d", msg.Rcode)
	}

	result := &Result{
		Domain: domain,
		Qtype:  typeName(qtype),
		Rcode:  rcode,
	}

	switch qtype {
	case mdns.TypeA:
		blocked := false
		for _, rr := range msg.Answer {
			if record, ok := rr.(*mdns.A); ok {
				result.Answers = append(result.Answers, record.A.String())

				if record.A.IsUnspecified() {
					blocked = true
				}
			}
		}

		result.Action = decideAction(blocked, result.Answers, msg.Rcode)
	case mdns.TypeAAAA:
		blocked := false
		for _, rr := range msg.Answer {
			if record, ok := rr.(*mdns.AAAA); ok {
				result.Answers = append(result.Answers, record.AAAA.String())

				if record.AAAA.IsUnspecified() {
					blocked = true
				}
			}
		}

		result.Action = decideAction(blocked, result.Answers, msg.Rcode)
	default:
		for _, rr := range msg.Answer {
			result.Answers = append(result.Answers, rr.String())
		}

		result.Action = decideAction(false, result.Answers, msg.Rcode)
	}

	return result
}

func decideAction(blocked bool, answers []string, rcode int) string {
	if blocked {
		return "blocked"
	}

	if len(answers) > 0 {
		return "allowed"
	}

	if rcode == mdns.RcodeNameError {
		return "nxdomain"
	}

	return "noanswer"
}

func typeName(qtype uint16) string {
	if name, ok := mdns.TypeToString[qtype]; ok {
		return name
	}

	return fmt.Sprintf("TYPE%d", qtype)
}

func roundMillis(duration time.Duration) float64 {
	return float64(duration.Microseconds()) / 1000.0
}
