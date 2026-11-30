package main

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/floegence/flowersec/flowersec-go/v7/internal/tunnelv3"
)

type capacityLimit int

func (limit *capacityLimit) UnmarshalJSON(data []byte) error {
	value, err := strconv.Atoi(string(data))
	if err != nil || value < 1 {
		return errors.New("capacity limits must be positive integers representable on this host")
	}
	*limit = capacityLimit(value)
	return nil
}

type runtimeCapacity struct {
	Active struct {
		DirectSessions    capacityLimit `json:"direct_sessions,omitempty"`
		TunnelActivePairs capacityLimit `json:"tunnel_active_pairs,omitempty"`
	} `json:"active,omitempty"`
	Admission struct {
		HandshakesInFlight     capacityLimit `json:"handshakes_in_flight,omitempty"`
		AuthorizationsInFlight capacityLimit `json:"authorizations_in_flight,omitempty"`
		NewLegsPerSecond       capacityLimit `json:"new_legs_per_second,omitempty"`
		NewLegsBurst           capacityLimit `json:"new_legs_burst,omitempty"`
		TunnelPendingLegs      capacityLimit `json:"tunnel_pending_legs,omitempty"`
	} `json:"admission,omitempty"`
}

func (capacity *runtimeCapacity) UnmarshalJSON(data []byte) error {
	var sections map[string]json.RawMessage
	if err := json.Unmarshal(data, &sections); err != nil || sections == nil {
		return &ConfigError{Field: "capacity", Err: errors.New("expected an object")}
	}
	for name, section := range sections {
		var limits map[string]*capacityLimit
		switch name {
		case "active":
			limits = map[string]*capacityLimit{"direct_sessions": &capacity.Active.DirectSessions, "tunnel_active_pairs": &capacity.Active.TunnelActivePairs}
		case "admission":
			limits = map[string]*capacityLimit{
				"handshakes_in_flight": &capacity.Admission.HandshakesInFlight, "authorizations_in_flight": &capacity.Admission.AuthorizationsInFlight,
				"new_legs_per_second": &capacity.Admission.NewLegsPerSecond, "new_legs_burst": &capacity.Admission.NewLegsBurst, "tunnel_pending_legs": &capacity.Admission.TunnelPendingLegs,
			}
		default:
			return &ConfigError{Field: "capacity", Err: errors.New("expected active or admission")}
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(section, &fields); err != nil || fields == nil {
			return &ConfigError{Field: "capacity." + name, Err: errors.New("expected an object")}
		}
		for key, raw := range fields {
			limit := limits[key]
			if limit == nil {
				return &ConfigError{Field: "capacity." + name, Err: errors.New("unrecognized capacity field")}
			}
			if err := limit.UnmarshalJSON(raw); err != nil {
				return &ConfigError{Field: "capacity." + name + "." + key, Err: err}
			}
		}
	}
	return nil
}

type boundedAuthorizer struct {
	authorizationProvider
	slots chan struct{}
}

func (provider *boundedAuthorizer) Authorize(ctx context.Context, input authorizationRequest) (authorizationResponse, error) {
	select {
	case provider.slots <- struct{}{}:
		defer func() { <-provider.slots }()
		return provider.authorizationProvider.Authorize(ctx, input)
	default:
		return authorizationResponse{}, tunnelv3.ErrCapacity
	}
}

type admissionRate struct {
	mu                     sync.Mutex
	rate, burst, available float64
	last                   time.Time
}

func (budget *admissionRate) take(now time.Time) bool {
	if budget == nil {
		return true
	}
	budget.mu.Lock()
	defer budget.mu.Unlock()
	if now.After(budget.last) {
		budget.available = min(budget.burst, budget.available+now.Sub(budget.last).Seconds()*budget.rate)
		budget.last = now
	}
	if budget.available < 1 {
		return false
	}
	budget.available--
	return true
}

func configured(value capacityLimit, fallback int) int {
	if value != 0 {
		return int(value)
	}
	return fallback
}

func (config Config) capacityReport() map[string]any {
	active := func(limit int) any {
		if limit == 0 {
			return "unlimited"
		}
		return limit
	}
	admission := config.Capacity.Admission
	return map[string]any{
		"active":    map[string]any{"direct_sessions": active(max(config.MaxDirectSessions, int(config.Capacity.Active.DirectSessions))), "tunnel_active_pairs": active(int(config.Capacity.Active.TunnelActivePairs))},
		"admission": map[string]int{"handshakes_in_flight": configured(admission.HandshakesInFlight, 1024), "authorizations_in_flight": configured(admission.AuthorizationsInFlight, 1024), "tunnel_pending_legs": configured(admission.TunnelPendingLegs, 1024), "new_legs_per_second": configured(admission.NewLegsPerSecond, 1500), "new_legs_burst": configured(admission.NewLegsBurst, 3000)},
	}
}
