// Command plugin-spotify brings Spotify accounts into HomeSphere as media
// players: now playing, play/pause, skip, volume, shuffle, repeat, the
// Spotify Connect device and the user's playlists. It uses the official Web
// API with OAuth (authorization code with PKCE, no client secret).
package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Code-Sphere-Development/HomeSphere/sdk/go/pluginsdk"
)

// slot is a running account.
type slot struct {
	r    *runner
	stop context.CancelFunc
}

type handler struct {
	mu       sync.Mutex
	out      sink
	ctx      context.Context
	locale   string
	cfg      config
	dataDir  string
	accounts []account
	slots    map[string]*slot
	pending  map[string]*pendingAuth

	// Seams (zero values select the real ones).
	hc        *http.Client
	apiBase   string
	authBase  string
	pollEvery time.Duration // instead of poll_seconds
	idle      time.Duration
	settle    time.Duration
	manual    bool // no polling loop: tests call poll themselves
	now       func() time.Time
}

func main() { pluginsdk.Run("spotify", &handler{}) }

func (h *handler) Start(ctx context.Context, c *pluginsdk.Client, raw json.RawMessage) error {
	h.mu.Lock()
	h.locale = c.Locale()
	h.mu.Unlock()
	return h.start(ctx, c, raw)
}

// start returns at once: the first contact with Spotify happens in the
// background, so the plugin is Ready even while Spotify is unreachable.
func (h *handler) start(ctx context.Context, out sink, raw json.RawMessage) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.out, h.ctx = out, ctx
	if h.dataDir == "" {
		h.dataDir = os.Getenv(pluginsdk.EnvData)
	}
	if h.hc == nil {
		h.hc = newHTTPClient()
	}
	if h.apiBase == "" {
		h.apiBase = defaultAPIBase
	}
	if h.authBase == "" {
		h.authBase = defaultAuthBase
	}
	if h.now == nil {
		h.now = time.Now
	}
	h.slots = map[string]*slot{}
	h.pending = map[string]*pendingAuth{}
	cfg, err := parseConfig(raw)
	if err != nil {
		out.Logf("warn", "Spotify plugin configuration invalid: %v", err)
	}
	h.cfg = cfg
	accts, err := store{h.dataDir}.load()
	if err != nil {
		out.Logf("warn", "Spotify plugin: the saved accounts cannot be read: %v", err)
	}
	h.accounts = accts
	for _, a := range h.accounts {
		h.startLocked(a)
	}
	return nil
}

func (h *handler) every() time.Duration {
	if h.pollEvery > 0 {
		return h.pollEvery
	}
	return h.cfg.pollEvery()
}

// startLocked starts the runner of an account. h.mu is held.
func (h *handler) startLocked(a account) {
	id := a.ID
	api := newAPIClient(h.hc, h.apiBase, h.authBase, a.ClientID, a.Refresh)
	api.onToken = func(token string) { h.persistToken(id, token) }
	r := newRunner(a, api, h.out, h.locale)
	if h.settle > 0 {
		r.settle = h.settle
	}
	r.idle = h.idle
	sl := &slot{r: r, stop: func() {}}
	h.slots[id] = sl
	if h.manual {
		return
	}
	rctx, cancel := context.WithCancel(h.ctx)
	sl.stop = cancel
	go r.run(rctx, h.every())
}

// persistToken stores a refresh token Spotify rotated.
func (h *handler) persistToken(id, token string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range h.accounts {
		if h.accounts[i].ID == id {
			h.accounts[i].Refresh = token
			if err := (store{h.dataDir}).save(h.accounts); err != nil {
				h.out.Logf("warn", "Spotify plugin: saving the new sign-in failed: %v", err)
			}
			return
		}
	}
}

// ConfigChanged applies a new configuration: the runners start again with
// the new interval.
func (h *handler) ConfigChanged(_ context.Context, raw json.RawMessage) error {
	cfg, err := parseConfig(raw)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cfg = cfg
	for id, s := range h.slots {
		s.stop()
		delete(h.slots, id)
	}
	for _, a := range h.accounts {
		h.startLocked(a)
	}
	return err
}

func (h *handler) runners() []*runner {
	h.mu.Lock()
	defer h.mu.Unlock()
	keys := make([]string, 0, len(h.slots))
	for k := range h.slots {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*runner, 0, len(keys))
	for _, k := range keys {
		out = append(out, h.slots[k].r)
	}
	return out
}

func (h *handler) Command(ctx context.Context, extCapID, name string, args map[string]any) error {
	rs := h.runners()
	for _, r := range rs {
		if r.hasCapability(extCapID) {
			return r.command(ctx, extCapID, name, args)
		}
	}
	if len(rs) == 0 || !strings.HasPrefix(extCapID, "spotify-") {
		return pluginsdk.ErrUnavailable
	}
	return pluginsdk.Errorf("invalid_args", "unknown capability %q", extCapID)
}

func (h *handler) Snapshot(context.Context, string) ([]byte, string, error) {
	return nil, "", pluginsdk.Errorf("unsupported", "the Spotify plugin has no snapshots")
}
