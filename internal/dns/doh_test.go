package dns

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestClassifyBlockedAndAllowed(t *testing.T) {
	blocked := new(mdns.Msg)
	blocked.SetQuestion("ads.example.com.", mdns.TypeA)
	blocked.Response = true
	blocked.Answer = []mdns.RR{&mdns.A{
		Hdr: mdns.RR_Header{Name: "ads.example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
		A:   []byte{0, 0, 0, 0},
	}}

	result := classify(blocked, "ads.example.com", mdns.TypeA)
	if result.Action != "blocked" {
		t.Fatalf("expected blocked, got %s", result.Action)
	}

	allowed := new(mdns.Msg)
	allowed.SetQuestion("example.com.", mdns.TypeA)
	allowed.Response = true
	allowed.Answer = []mdns.RR{&mdns.A{
		Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
		A:   []byte{93, 184, 216, 34},
	}}

	result = classify(allowed, "example.com", mdns.TypeA)
	if result.Action != "allowed" {
		t.Fatalf("expected allowed, got %s", result.Action)
	}

	if len(result.Answers) != 1 || result.Answers[0] != "93.184.216.34" {
		t.Fatalf("unexpected answers: %v", result.Answers)
	}
}

func TestQueryDoHAndInputHelpers(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req mdns.Msg

		if err := req.Unpack(body); err != nil {
			t.Fatalf("bad dns message: %v", err)
		}

		reply := new(mdns.Msg)
		reply.SetReply(&req)

		if req.Question[0].Name == "ads.example.com." {
			reply.Answer = []mdns.RR{&mdns.A{
				Hdr: mdns.RR_Header{Name: "ads.example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
				A:   []byte{0, 0, 0, 0},
			}}
		} else {
			reply.Answer = []mdns.RR{&mdns.A{
				Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
				A:   []byte{93, 184, 216, 34},
			}}
		}

		packed, _ := reply.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(packed)
	}))
	defer server.Close()

	result, err := QueryDoH(context.Background(), server.URL, "ads.example.com", mdns.TypeA)
	if err != nil {
		t.Fatalf("QueryDoH: %v", err)
	}

	if result.Action != "blocked" {
		t.Fatalf("expected blocked, got %s", result.Action)
	}

	domain, err := NormalizeDomain("https://Example.COM./some/path")
	if err != nil || domain != "example.com" {
		t.Fatalf("NormalizeDomain: %q %v", domain, err)
	}

	if _, err := NormalizeDomain("not a domain"); err == nil {
		t.Fatalf("expected an error for an invalid domain")
	}

	code, name, err := ParseType("aaaa")
	if err != nil || code != mdns.TypeAAAA || name != "AAAA" {
		t.Fatalf("ParseType: %d %q %v", code, name, err)
	}

	if _, _, err := ParseType("NOPE"); err == nil {
		t.Fatalf("expected an error for an unknown query type")
	}
}
