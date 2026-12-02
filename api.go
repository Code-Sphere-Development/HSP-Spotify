package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultAPIBase  = "https://api.spotify.com/v1"
	defaultAuthBase = "https://accounts.spotify.com"
	maxBody         = 2 << 20 // bytes read from any response
	requestTimeout  = 15 * time.Second
	defaultRetry    = 5 * time.Second
	maxRetry        = 5 * time.Minute
	tokenSkew       = 60 * time.Second
)

// apiError is an error with a snake_case code the page can translate. It
// never contains a token, a password or an authorization code.
type apiError struct {
	Code       string
	Msg        string
	Status     int
	RetryAfter time.Duration
}

func (e *apiError) Error() string {
	if e.Msg == "" {
		return e.Code
	}
	return e.Code + ": " + e.Msg
}

func errCode(err error) string {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.Code
	}
	return ""
}

// cleanMsg shortens text from the server (it is shown in logs and errors).
func cleanMsg(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	return strings.TrimSpace(s)
}

// newHTTPClient never follows redirects: neither the Web API nor the token
// endpoint redirect, and a redirect must not carry the bearer token away.
func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout:       requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// tokenResponse is the answer of the token endpoint.
type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
}

func retryAfter(h http.Header) time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(h.Get("Retry-After")))
	if err != nil || n < 0 {
		return defaultRetry
	}
	d := time.Duration(n) * time.Second
	if d > maxRetry {
		d = maxRetry
	}
	return d
}

// postToken calls the token endpoint (authorization code or refresh).
func postToken(ctx context.Context, hc *http.Client, authBase string, form url.Values) (tokenResponse, error) {
	var tr tokenResponse
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, authBase+"/api/token", strings.NewReader(form.Encode()))
	if err != nil {
		return tr, &apiError{Code: "unavailable"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := hc.Do(req)
	if err != nil {
		return tr, &apiError{Code: "unavailable", Msg: "the token endpoint cannot be reached"}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if resp.StatusCode == http.StatusTooManyRequests {
		return tr, &apiError{Code: "rate_limited", Status: 429, RetryAfter: retryAfter(resp.Header)}
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &e)
		switch {
		case e.Error == "invalid_grant" && form.Get("grant_type") == "refresh_token":
			return tr, &apiError{Code: "auth_expired", Status: resp.StatusCode}
		case e.Error == "invalid_grant":
			return tr, &apiError{Code: "invalid_code", Status: resp.StatusCode}
		case e.Error == "invalid_client":
			return tr, &apiError{Code: "invalid_client", Status: resp.StatusCode}
		case resp.StatusCode >= 500:
			return tr, &apiError{Code: "unavailable", Status: resp.StatusCode}
		}
		return tr, &apiError{Code: "auth_failed", Status: resp.StatusCode, Msg: cleanMsg(e.Error)}
	}
	if err := json.Unmarshal(body, &tr); err != nil || tr.AccessToken == "" {
		return tr, &apiError{Code: "unavailable", Msg: "the token answer is not valid"}
	}
	return tr, nil
}

// apiClient talks to the Web API for one account. The refresh token and the
// access token live here; they never leave it except through onToken (the
// store for a rotated refresh token).
type apiClient struct {
	hc       *http.Client
	apiBase  string
	authBase string
	clientID string
	now      func() time.Time

	mu      sync.Mutex
	refresh string
	access  string
	expires time.Time
	blocked time.Time // no request before (429)
	onToken func(refresh string)
}

func newAPIClient(hc *http.Client, apiBase, authBase, clientID, refresh string) *apiClient {
	return &apiClient{hc: hc, apiBase: apiBase, authBase: authBase, clientID: clientID, refresh: refresh, now: time.Now}
}

// secrets are the token values to keep out of log lines.
func (c *apiClient) secrets() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var s []string
	for _, v := range []string{c.refresh, c.access} {
		if v != "" {
			s = append(s, v)
		}
	}
	return s
}

func (c *apiClient) blockedFor() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d := c.blocked.Sub(c.now()); d > 0 {
		return d
	}
	return 0
}

func (c *apiClient) block(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if until := c.now().Add(d); until.After(c.blocked) {
		c.blocked = until
	}
}

// token returns a valid access token, refreshing it when needed.
func (c *apiClient) token(ctx context.Context, force bool) (string, error) {
	c.mu.Lock()
	if !force && c.access != "" && c.now().Add(tokenSkew).Before(c.expires) {
		defer c.mu.Unlock()
		return c.access, nil
	}
	refresh := c.refresh
	c.mu.Unlock()
	tr, err := postToken(ctx, c.hc, c.authBase, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {c.clientID}})
	if err != nil {
		var ae *apiError
		if errors.As(err, &ae) && ae.Code == "rate_limited" {
			c.block(ae.RetryAfter)
		}
		return "", err
	}
	c.mu.Lock()
	c.access = tr.AccessToken
	c.expires = c.now().Add(time.Duration(tr.ExpiresIn) * time.Second)
	rotated := tr.RefreshToken != "" && tr.RefreshToken != c.refresh
	if rotated {
		c.refresh = tr.RefreshToken
	}
	cb, nr := c.onToken, c.refresh
	c.mu.Unlock()
	if rotated && cb != nil {
		cb(nr)
	}
	return tr.AccessToken, nil
}

// do sends one API request and decodes a JSON answer into out (if not nil).
// A 204 answer is reported as status 204 without a body.
func (c *apiClient) do(ctx context.Context, method, path string, q url.Values, body, out any) (int, error) {
	for attempt := 0; ; attempt++ {
		if d := c.blockedFor(); d > 0 {
			return 0, &apiError{Code: "rate_limited", Status: 429, RetryAfter: d}
		}
		tok, err := c.token(ctx, attempt > 0)
		if err != nil {
			return 0, err
		}
		u := c.apiBase + path
		if len(q) > 0 {
			u += "?" + q.Encode()
		}
		var rd io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				return 0, &apiError{Code: "invalid_args"}
			}
			rd = strings.NewReader(string(b))
		}
		req, err := http.NewRequestWithContext(ctx, method, u, rd)
		if err != nil {
			return 0, &apiError{Code: "unavailable"}
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.hc.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			return 0, &apiError{Code: "unavailable", Msg: "Spotify cannot be reached"}
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusUnauthorized && attempt == 0:
			continue // the access token was revoked or expired early: refresh once
		case resp.StatusCode == http.StatusUnauthorized:
			return resp.StatusCode, &apiError{Code: "auth_expired", Status: 401}
		case resp.StatusCode == http.StatusTooManyRequests:
			d := retryAfter(resp.Header)
			c.block(d)
			return resp.StatusCode, &apiError{Code: "rate_limited", Status: 429, RetryAfter: d}
		case resp.StatusCode == http.StatusNoContent:
			return resp.StatusCode, nil
		case resp.StatusCode >= 200 && resp.StatusCode < 300:
			if out != nil && len(raw) > 0 {
				if err := json.Unmarshal(raw, out); err != nil {
					return resp.StatusCode, &apiError{Code: "unavailable", Msg: "the answer is not valid"}
				}
			}
			return resp.StatusCode, nil
		}
		return resp.StatusCode, apiFailure(resp.StatusCode, raw)
	}
}

// apiFailure maps an error answer of the Web API to a code.
func apiFailure(status int, raw []byte) error {
	var e struct {
		Error struct {
			Message string `json:"message"`
			Reason  string `json:"reason"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &e)
	msg := cleanMsg(e.Error.Message)
	reason := strings.ToUpper(e.Error.Reason)
	switch {
	case reason == "PREMIUM_REQUIRED" || strings.Contains(strings.ToLower(msg), "premium required"):
		return &apiError{Code: "premium_required", Status: status, Msg: msg}
	case reason == "NO_ACTIVE_DEVICE":
		return &apiError{Code: "no_active_device", Status: status, Msg: msg}
	case status == http.StatusNotFound:
		return &apiError{Code: "not_found", Status: status, Msg: msg}
	case status == http.StatusForbidden:
		return &apiError{Code: "forbidden", Status: status, Msg: msg}
	case status == http.StatusBadRequest:
		return &apiError{Code: "invalid_args", Status: status, Msg: msg}
	case status >= 500:
		return &apiError{Code: "unavailable", Status: status, Msg: msg}
	}
	return &apiError{Code: "failed", Status: status, Msg: msg}
}

// --- Web API calls -----------------------------------------------------------

type profile struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	Product     string `json:"product"`
}

func (c *apiClient) me(ctx context.Context) (profile, error) {
	var p profile
	_, err := c.do(ctx, http.MethodGet, "/me", nil, nil, &p)
	return p, err
}

type image struct {
	URL   string `json:"url"`
	Width int    `json:"width"`
}

type connectDevice struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Type          string `json:"type"`
	IsActive      bool   `json:"is_active"`
	VolumePercent *int   `json:"volume_percent"`
	SupportsVol   *bool  `json:"supports_volume"`
}

type playerState struct {
	Device     *connectDevice `json:"device"`
	Shuffle    bool           `json:"shuffle_state"`
	Repeat     string         `json:"repeat_state"`
	IsPlaying  bool           `json:"is_playing"`
	ProgressMS int64          `json:"progress_ms"`
	Item       *struct {
		Type       string `json:"type"`
		Name       string `json:"name"`
		DurationMS int64  `json:"duration_ms"`
		Album      *struct {
			Name   string  `json:"name"`
			Images []image `json:"images"`
		} `json:"album"`
		Artists []struct {
			Name string `json:"name"`
		} `json:"artists"`
		Show *struct {
			Name      string  `json:"name"`
			Publisher string  `json:"publisher"`
			Images    []image `json:"images"`
		} `json:"show"`
		Images []image `json:"images"`
	} `json:"item"`
	Context *struct {
		Type string `json:"type"`
		URI  string `json:"uri"`
	} `json:"context"`
}

// player returns the playback state; nil means no active device (204).
func (c *apiClient) player(ctx context.Context) (*playerState, error) {
	var ps playerState
	st, err := c.do(ctx, http.MethodGet, "/me/player", url.Values{"additional_types": {"episode"}}, nil, &ps)
	if err != nil {
		return nil, err
	}
	if st == http.StatusNoContent || (ps.Device == nil && ps.Item == nil) {
		return nil, nil
	}
	return &ps, nil
}

func (c *apiClient) devices(ctx context.Context) ([]connectDevice, error) {
	var out struct {
		Devices []connectDevice `json:"devices"`
	}
	if _, err := c.do(ctx, http.MethodGet, "/me/player/devices", nil, nil, &out); err != nil {
		return nil, err
	}
	return out.Devices, nil
}

type playlist struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

const (
	playlistPage = 50
	maxPlaylists = 200
)

func (c *apiClient) playlists(ctx context.Context) ([]playlist, error) {
	var all []playlist
	for offset := 0; offset < maxPlaylists; offset += playlistPage {
		var page struct {
			Items []*playlist `json:"items"` // entries can be null
			Next  string      `json:"next"`
		}
		q := url.Values{"limit": {strconv.Itoa(playlistPage)}, "offset": {strconv.Itoa(offset)}}
		if _, err := c.do(ctx, http.MethodGet, "/me/playlists", q, nil, &page); err != nil {
			return nil, err
		}
		for _, p := range page.Items {
			if p != nil && p.ID != "" {
				all = append(all, *p)
			}
		}
		if page.Next == "" || len(page.Items) == 0 {
			break
		}
	}
	return all, nil
}

func withDevice(id string) url.Values {
	if id == "" {
		return nil
	}
	return url.Values{"device_id": {id}}
}

func (c *apiClient) play(ctx context.Context, deviceID, contextURI string) error {
	var body any
	if contextURI != "" {
		body = map[string]string{"context_uri": contextURI}
	}
	_, err := c.do(ctx, http.MethodPut, "/me/player/play", withDevice(deviceID), body, nil)
	return err
}

func (c *apiClient) pause(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodPut, "/me/player/pause", nil, nil, nil)
	return err
}

func (c *apiClient) skip(ctx context.Context, next bool) error {
	p := "/me/player/previous"
	if next {
		p = "/me/player/next"
	}
	_, err := c.do(ctx, http.MethodPost, p, nil, nil, nil)
	return err
}

func (c *apiClient) setVolume(ctx context.Context, pct int) error {
	_, err := c.do(ctx, http.MethodPut, "/me/player/volume", url.Values{"volume_percent": {strconv.Itoa(pct)}}, nil, nil)
	return err
}

func (c *apiClient) setShuffle(ctx context.Context, on bool) error {
	_, err := c.do(ctx, http.MethodPut, "/me/player/shuffle", url.Values{"state": {strconv.FormatBool(on)}}, nil, nil)
	return err
}

func (c *apiClient) setRepeat(ctx context.Context, mode string) error {
	_, err := c.do(ctx, http.MethodPut, "/me/player/repeat", url.Values{"state": {mode}}, nil, nil)
	return err
}

func (c *apiClient) transfer(ctx context.Context, deviceID string, play bool) error {
	_, err := c.do(ctx, http.MethodPut, "/me/player", nil, map[string]any{"device_ids": []string{deviceID}, "play": play}, nil)
	return err
}

func (c *apiClient) refreshToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.refresh
}
