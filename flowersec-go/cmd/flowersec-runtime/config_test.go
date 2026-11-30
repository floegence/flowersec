package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/floegence/flowersec/flowersec-go/v8/internal/admissionv3"
)

func TestDecodeConfigAppliesBoundedDefaults(t *testing.T) {
	config, err := decodeConfig([]byte(validConfigJSON()))
	if err != nil {
		t.Fatal(err)
	}
	if config.MaxInboundStreams != 32 || config.MaxDirectSessions != 0 ||
		config.AdmissionTimeoutSeconds != 10 || config.ShutdownTimeoutSeconds != 10 ||
		config.Authorization.TimeoutSeconds != 5 {
		t.Fatalf("unexpected normalized config: %+v", config)
	}
}

func TestDecodeConfigReturnsTypedFieldErrors(t *testing.T) {
	tests := []struct {
		name string
		edit func(string) string
	}{
		{name: "unknown field", edit: func(value string) string { return strings.Replace(value, `"tls":`, `"unknown":true,"tls":`, 1) }},
		{name: "insecure authorization", edit: func(value string) string {
			return strings.Replace(value, "https://auth.example/authorize", "http://auth.example/authorize", 1)
		}},
		{name: "duplicate UDP listener", edit: func(value string) string {
			return strings.Replace(value, `"tunnel":"127.0.0.1:4444"`, `"tunnel":"127.0.0.1:3333"`, 1)
		}},
		{name: "wildcard origin", edit: func(value string) string { return strings.Replace(value, "https://app.example", "*", 1) }},
		{name: "unbounded streams", edit: func(value string) string {
			return strings.Replace(value, `"max_inbound_streams":32`, `"max_inbound_streams":129`, 1)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := decodeConfig([]byte(test.edit(validConfigJSON())))
			if err == nil || !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("expected typed config error, got %v", err)
			}
			var fieldError *ConfigError
			if !errors.As(err, &fieldError) || fieldError.Field == "" {
				t.Fatalf("expected field context, got %v", err)
			}
		})
	}
}

func TestDeviceCapacityConfiguration(t *testing.T) {
	for _, count := range []int{1, 512, 513, 1024, 1025, 4096, 4097, 65535, 65536, 65537, 300000, 1000000} {
		fields := fmt.Sprintf(`"capacity":{"active":{"direct_sessions":%d,"tunnel_active_pairs":%d},"admission":{"handshakes_in_flight":2,"tunnel_pending_legs":3}},`, count, count)
		config, err := decodeConfig([]byte(strings.Replace(validConfigJSON(), `"tls":`, fields+`"tls":`, 1)))
		if err != nil || int(config.Capacity.Active.DirectSessions) != count || int(config.Capacity.Active.TunnelActivePairs) != count {
			t.Fatalf("capacity %d: %+v, %v", count, config.Capacity, err)
		}
	}
	for _, field := range []string{`"capacity":{"active":{"direct_sessions":0}}`, `"capacity":{"active":{"direct_sessions":null}}`, `"capacity":{"admission":{"handshakes_in_flight":1.5}}`, `"max_direct_sessions":1,"capacity":{"active":{"direct_sessions":2}}`} {
		if _, err := decodeConfig([]byte(strings.Replace(validConfigJSON(), `"tls":`, field+`,"tls":`, 1))); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("invalid configuration accepted: %s (%v)", field, err)
		}
	}
}

func TestCapacityObjectDiagnostics(t *testing.T) {
	for raw, path := range map[string]string{
		`"capacity":null`:                             "capacity",
		`"capacity":{"active":null}`:                  "capacity.active",
		`"capacity":{"admission":[]}`:                 "capacity.admission",
		`"capacity":{"active":{"direct_sessions":0}}`: "capacity.active.direct_sessions",
		`"max_direct_sessions":null`:                  "max_direct_sessions",
	} {
		_, err := decodeConfig([]byte(strings.Replace(validConfigJSON(), `"tls":`, raw+`,"tls":`, 1)))
		var invalid *ConfigError
		if !errors.As(err, &invalid) || invalid.Field != path {
			t.Errorf("%s produced %v, want %s", raw, err, path)
		}
	}
}

func TestActiveCapacityAndHandshakeLifetime(t *testing.T) {
	for _, limit := range []int{0, 2} {
		gate := admissionv3.NewDirectCapacity(limit, 1)
		finish, closeFirst, ok := gate.Acquire()
		if !ok {
			t.Fatal("first handshake rejected")
		}
		if _, _, ok := gate.Acquire(); ok {
			t.Fatal("concurrent handshake admitted")
		}
		finish()
		finishSecond, closeSecond, ok := gate.Acquire()
		if !ok {
			t.Fatal("live session retained handshake permit")
		}
		finishSecond()
		_, closeThird, ok := gate.Acquire()
		if ok != (limit == 0) {
			t.Fatalf("unexpected third admission with limit %d", limit)
		}
		if ok {
			closeThird()
		}
		closeSecond()
		closeFirst()
		closeFirst()
		_, release, ok := gate.Acquire()
		if !ok {
			t.Fatal("capacity leaked")
		}
		release()
	}
}

func TestLegacyExplicitZeroResolvesToExistingQuota(t *testing.T) {
	raw := strings.Replace(validConfigJSON(), `"tls":`, `"max_direct_sessions":0,"tls":`, 1)
	config, err := decodeConfig([]byte(raw))
	if err != nil || config.MaxDirectSessions != 512 {
		t.Fatalf("legacy zero: %v, %v", config.MaxDirectSessions, err)
	}
	raw = strings.Replace(raw, `"tls":`, `"capacity":{"active":{"direct_sessions":1}},"tls":`, 1)
	if _, err := decodeConfig([]byte(raw)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("overlapping quota: %v", err)
	}
}

func TestAdmissionRateRefillsWithoutChargingLiveConnections(t *testing.T) {
	start := time.Now()
	budget := admissionRate{rate: 2, burst: 2, available: 2, last: start}
	if !budget.take(start) || !budget.take(start) || budget.take(start) || budget.take(start.Add(499*time.Millisecond)) || !budget.take(start.Add(500*time.Millisecond)) {
		t.Fatal("unexpected burst or refill boundary")
	}
}

func TestDecodeConfigRejectsTrailingJSON(t *testing.T) {
	_, err := decodeConfig([]byte(validConfigJSON() + `{}`))
	if err == nil || !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected typed config error, got %v", err)
	}
}

func validConfigJSON() string {
	return `{
  "tls":{"certificate_file":"server.crt","private_key_file":"server.key"},
  "listeners":{"wss":"127.0.0.1:3333","raw_quic":{"direct":"127.0.0.1:3333","tunnel":"127.0.0.1:4444"},"webtransport":"127.0.0.1:5555"},
  "authorization":{"url":"https://auth.example/authorize","release_url":"https://auth.example/release"},
  "allowed_origins":["https://app.example"],
  "admission_reasons":["policy_denied"],
  "max_inbound_streams":32
}`
}
