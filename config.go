package main

import (
	"encoding/json"
	"fmt"
	"time"
)

const (
	minPollSeconds     = 2
	maxPollSeconds     = 60
	defaultPollSeconds = 5
)

type config struct {
	PollSeconds int `json:"poll_seconds"`
}

// parseConfig reads the plugin configuration; an empty one gives defaults.
// On an invalid value the defaults are returned together with the error.
func parseConfig(raw json.RawMessage) (config, error) {
	cfg := config{PollSeconds: defaultPollSeconds}
	if len(raw) == 0 || string(raw) == "null" {
		return cfg, nil
	}
	var in struct {
		PollSeconds *int `json:"poll_seconds"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return cfg, fmt.Errorf("configuration is not valid: %w", err)
	}
	if in.PollSeconds != nil {
		if *in.PollSeconds < minPollSeconds || *in.PollSeconds > maxPollSeconds {
			return cfg, fmt.Errorf("poll_seconds must be %d to %d", minPollSeconds, maxPollSeconds)
		}
		cfg.PollSeconds = *in.PollSeconds
	}
	return cfg, nil
}

// pollEvery is the interval while music plays; idle polling is slower.
func (c config) pollEvery() time.Duration { return time.Duration(c.PollSeconds) * time.Second }

func idleEvery(playing time.Duration) time.Duration {
	if d := 3 * playing; d > 15*time.Second {
		return d
	}
	return 15 * time.Second
}
