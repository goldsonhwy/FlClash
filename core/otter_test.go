package core

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestDecodeOtterLinkStandalone(t *testing.T) {
	// Build a valid otter:// link
	invitation := map[string]any{
		"server":        "example.test:443",
		"server_name":   "example.test",
		"token":         "tok1",
		"certificate":   "MIIBIjANBgkqh",
		"enable_quic":   true,
	}
	data, _ := json.Marshal(invitation)
	encoded := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString(data)
	link := "otter://" + encoded + "#My Node"

	proxy, ok := decodeOtterLink(link)
	if !ok {
		t.Fatal("decodeOtterLink returned false for valid link")
	}
	if proxy["type"] != "otter" {
		t.Errorf("type = %v, want otter", proxy["type"])
	}
	if proxy["server"] != "example.test" {
		t.Errorf("server = %v, want example.test", proxy["server"])
	}
	if proxy["port"] != 443 {
		t.Errorf("port = %v, want 443", proxy["port"])
	}
	if proxy["name"] != "My Node" {
		t.Errorf("name = %v, want My Node", proxy["name"])
	}
	// Verify the invitation map is preserved
	inv, ok := proxy["otter"].(map[string]any)
	if !ok {
		t.Fatal("otter invitation not found in proxy")
	}
	if inv["token"] != "tok1" {
		t.Errorf("invitation token = %v, want tok1", inv["token"])
	}
}

func TestEncodeOtterShareLinkStandalone(t *testing.T) {
	proxy := map[string]any{
		"name":        "otter node",
		"type":        "otter",
		"server":      "example.test",
		"port":        443,
		"server-name": "example.test",
		"token":       "tok1",
		"certificate": "MIIBIjANBgkqh",
		"enable-quic": true,
		"otter": map[string]any{
			"server":        "example.test:443",
			"server_name":   "example.test",
			"token":         "tok1",
			"certificate":   "MIIBIjANBgkqh",
			"enable_quic":   true,
		},
	}
	links := handleEncodeShareLinks(ProxiesParams{Proxies: []map[string]any{proxy}})
	if len(links) != 1 || links[0] == "" {
		t.Fatalf("encoded links = %v", links)
	}
	if !strings.HasPrefix(links[0], "otter://") {
		t.Fatalf("link = %q, want otter:// prefix", links[0])
	}
	// Decode it back
	decoded := handleDecodeShareLinks(LinesParams{Lines: []string{links[0]}})
	if len(decoded) != 1 || len(decoded[0]) != 1 {
		t.Fatalf("decoded = %v", decoded)
	}
	m := decoded[0][0]
	if m["type"] != "otter" {
		t.Errorf("type = %v, want otter", m["type"])
	}
	if m["server"] != "example.test" {
		t.Errorf("server = %v, want example.test", m["server"])
	}
	if m["port"] != 443 {
		t.Errorf("port = %v, want 443", m["port"])
	}
	if m["name"] != "otter node" {
		t.Errorf("name = %v, want otter node", m["name"])
	}
}

func TestDecodeInvalidOtterLink(t *testing.T) {
	// Invalid base64 payload
	_, ok := decodeOtterLink("otter://%%%#fragment")
	if ok {
		t.Error("decodeOtterLink accepted invalid base64 payload")
	}
}

func TestSplitOtterHostPort(t *testing.T) {
	// Standard host:port
	host, port, err := splitOtterHostPort("example.test:443")
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if host != "example.test" || port != 443 {
		t.Errorf("got %s:%d, want example.test:443", host, port)
	}

	// Bare host
	host, port, err = splitOtterHostPort("203.0.113.10")
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if host != "203.0.113.10" || port != 443 {
		t.Errorf("got %s:%d, want 203.0.113.10:443", host, port)
	}

	// Bracketed IPv6
	host, port, err = splitOtterHostPort("[2001:db8::1]:8443")
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if host != "2001:db8::1" || port != 8443 {
		t.Errorf("got %s:%d, want 2001:db8::1:8443", host, port)
	}

	// Empty
	_, _, err = splitOtterHostPort("")
	if err == nil {
		t.Error("expected error for empty server")
	}

	// Invalid port
	_, _, err = splitOtterHostPort("example.test:abc")
	if err == nil {
		t.Error("expected error for invalid port")
	}
}

func TestEncodeOtterNoServer(t *testing.T) {
	links := handleEncodeShareLinks(ProxiesParams{Proxies: []map[string]any{
		{"name": "no server", "type": "otter", "token": "tok"},
	}})
	if links[0] != "" {
		t.Errorf("expected empty link, got %q", links[0])
	}
}

func TestDecodeOtterBareHost(t *testing.T) {
	// Build a link with a bare host
	invitation := map[string]any{
		"server":        "203.0.113.10",
		"server_name":   "203.0.113.10",
		"token":         "tok",
		"certificate":   "MIIBIjANBgkqh",
	}
	data, _ := json.Marshal(invitation)
	encoded := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString(data)
	link := "otter://" + encoded + "#" + "203.0.113.10"

	proxy, ok := decodeOtterLink(link)
	if !ok {
		t.Fatal("decodeOtterLink returned false")
	}
	if proxy["server"] != "203.0.113.10" {
		t.Errorf("server = %v, want 203.0.113.10", proxy["server"])
	}
	if proxy["port"] != 443 {
		t.Errorf("port = %v, want 443", proxy["port"])
	}
}

func TestSplitOtterPayload(t *testing.T) {
	// With fragment
	payload, display := splitOtterPayload("otter://abc123#My Node")
	if payload != "abc123" || display != "My Node" {
		t.Errorf("got %q/%q, want abc123/My Node", payload, display)
	}

	// Without fragment
	payload, display = splitOtterPayload("otter://abc123")
	if payload != "abc123" || display != "" {
		t.Errorf("got %q/%q, want abc123/", payload, display)
	}

	// Empty
	payload, display = splitOtterPayload("otter://")
	if payload != "" || display != "" {
		t.Errorf("got %q/%q, want empty", payload, display)
	}
}


