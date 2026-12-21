package localproxy

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	WindowsServiceName = "CoolDNSProxy"
	DefaultListenAddr  = "127.0.0.1:53"
	DefaultTimeout     = 8 * time.Second
)

var defaultBootstrapDNS = []string{"1.1.1.1:53", "8.8.8.8:53"}

type Config struct {
	DoHURL       string   `json:"doh_url"`
	DoHIP        string   `json:"doh_ip,omitempty"`
	ListenAddr   string   `json:"listen_addr,omitempty"`
	BootstrapDNS []string `json:"bootstrap_dns,omitempty"`
	TimeoutMS    int      `json:"timeout_ms,omitempty"`
}

func (c Config) normalized() (Config, error) {
	c.DoHURL = strings.TrimSpace(c.DoHURL)

	if c.DoHURL == "" {
		return c, errors.New("doh_url is required")
	}

	parsed, err := url.Parse(c.DoHURL)
	if err != nil || parsed.Hostname() == "" {
		return c, errors.New("doh_url is not a valid URL")
	}

	switch parsed.Scheme {
	case "https":
	case "http":
		if !isLoopbackHost(parsed.Hostname()) {
			return c, errors.New("doh_url must use https")
		}
	default:
		return c, errors.New("doh_url must use https")
	}

	c.DoHIP = strings.TrimSpace(c.DoHIP)
	if c.DoHIP != "" && net.ParseIP(c.DoHIP) == nil {
		return c, errors.New("doh_ip is not a valid IP address")
	}

	c.ListenAddr = strings.TrimSpace(c.ListenAddr)
	if c.ListenAddr == "" {
		c.ListenAddr = DefaultListenAddr
	}

	host, port, err := net.SplitHostPort(c.ListenAddr)
	if err != nil {
		return c, fmt.Errorf("listen_addr is not valid: %w", err)
	}

	if host == "" || !isLoopbackHost(host) {
		return c, errors.New("listen_addr must bind to a loopback address such as 127.0.0.1")
	}

	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 0 || portNumber > 65535 {
		return c, errors.New("listen_addr must use a numeric port")
	}

	bootstrap := make([]string, 0, len(c.BootstrapDNS))
	for _, server := range c.BootstrapDNS {
		server = strings.TrimSpace(server)
		if server == "" {
			continue
		}

		if _, _, err := net.SplitHostPort(server); err != nil {
			return c, fmt.Errorf("bootstrap_dns entry %q is not valid", server)
		}

		bootstrap = append(bootstrap, server)
	}

	if len(bootstrap) == 0 {
		bootstrap = append([]string{}, defaultBootstrapDNS...)
	}

	c.BootstrapDNS = bootstrap

	if c.TimeoutMS == 0 {
		c.TimeoutMS = int(DefaultTimeout / time.Millisecond)
	}

	if c.TimeoutMS < 500 || c.TimeoutMS > 30000 {
		return c, errors.New("timeout_ms must be between 500 and 30000")
	}

	return c, nil
}

func isLoopbackHost(host string) bool {
	host = strings.TrimSpace(host)
	if strings.EqualFold(host, "localhost") {
		return true
	}

	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
