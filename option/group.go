package option

import "github.com/sagernet/sing/common/json/badoption"

type SelectorOutboundOptions struct {
	Outbounds                 []string `json:"outbounds" reference:"outbound"`
	Default                   string   `json:"default,omitempty" reference:"outbound"`
	InterruptExistConnections bool     `json:"interrupt_exist_connections,omitempty"`
}

type URLTestOutboundOptions struct {
	Outbounds                 []string           `json:"outbounds" reference:"outbound"`
	URL                       string             `json:"url,omitempty"`
	Interval                  badoption.Duration `json:"interval,omitempty"`
	Mode                      string             `json:"mode,omitempty" enum:"auto,fallback"`
	Tolerance                 uint16             `json:"tolerance,omitempty"`
	Samples                   int                `json:"samples,omitempty"`
	Window                    int                `json:"window,omitempty"`
	MaxLossRate               float64            `json:"max_loss_rate,omitempty"`
	Consecutive               int                `json:"consecutive,omitempty"`
	RecoveryConsecutive       int                `json:"recovery_consecutive,omitempty"`
	MaxFailures               int                `json:"max_failures,omitempty"`
	FastProbeCooldown         badoption.Duration `json:"fast_probe_cooldown,omitempty"`
	IdleTimeout               badoption.Duration `json:"idle_timeout,omitempty"`
	InterruptExistConnections bool               `json:"interrupt_exist_connections,omitempty"`
}
