package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Code-Sphere-Development/HomeSphere/sdk/go/pluginsdk"
)

const (
	testClientID = "0123456789abcdef0123456789abcdef"
	secretAccess = "ACCESS-TOKEN-SECRET-1"
	secretRefr   = "REFRESH-TOKEN-SECRET-1"
	secretCode   = "AUTH-CODE-SECRET-1"
)

// call is one request the fake received.
type call struct {
	Method, Path string
	Query        map[string]string
	Body         string
	Auth         string
}

// fakeSpotify is the token endpoint and the Web API on a loopback server.
type fakeSpotify struct {
	t   *testing.T
	srv *httptest.Server

	mu        sync.Mutex
	calls     []call
	accessSeq int
	expiresIn int
	rotate    string // refresh token to send with a refresh (rotation)
	challenge string // PKCE challenge the code belongs to
	codeOK    string
	scope     string
	tokenErr  string // error code answered by the token endpoint
	refreshOK string
	alsoOK    []string // other refresh tokens that are valid (second account)
	revoked   bool     // invalid_grant on refresh
	user      profile
	player    string // JSON of /me/player ("" = 204)
	devices   []connectDevice
	playlists []playlist
	status    map[string]int    // "METHOD path" -> forced status
	bodies    map[string]string // "METHOD path" -> forced body
	retry     string            // Retry-After for 429
	unauth    int               // answer 401 this many times
	valid     map[string]bool   // access tokens currently valid
	redirect  string            // GET /me/player answers 302 to this server
}

func newFake(t *testing.T) *fakeSpotify {
	t.Helper()
	f := &fakeSpotify{t: t, expiresIn: 3600, codeOK: secretCode, refreshOK: secretRefr, valid: map[string]bool{},
		scope:  "user-read-playback-state user-modify-playback-state user-read-currently-playing playlist-read-private playlist-read-collaborative",
		user:   profile{ID: "alice", DisplayName: "Alice", Product: "premium"},
		status: map[string]int{}, bodies: map[string]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeSpotify) apiBase() string { return f.srv.URL + "/v1" }

func (f *fakeSpotify) record(r *http.Request) call {
	body, _ := io.ReadAll(r.Body)
	q := map[string]string{}
	for k, v := range r.URL.Query() {
		q[k] = v[0]
	}
	c := call{Method: r.Method, Path: strings.TrimPrefix(r.URL.Path, "/v1"), Query: q, Body: string(body), Auth: r.Header.Get("Authorization")}
	f.calls = append(f.calls, c)
	return c
}

func (f *fakeSpotify) callsTo(method, path string) []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []call
	for _, c := range f.calls {
		if c.Method == method && c.Path == path {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeSpotify) countCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeSpotify) jsonErr(w http.ResponseWriter, status int, msg, reason string) {
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"error":{"status":%d,"message":%q,"reason":%q}}`, status, msg, reason)
}

func (f *fakeSpotify) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.record(r)
	if r.URL.Path == "/api/token" {
		f.token(w, r, c)
		return
	}
	key := r.Method + " " + strings.TrimPrefix(r.URL.Path, "/v1")
	if f.unauth > 0 {
		f.unauth--
		f.jsonErr(w, 401, "The access token expired", "")
		return
	}
	if !f.valid[strings.TrimPrefix(c.Auth, "Bearer ")] {
		f.jsonErr(w, 401, "Invalid access token", "")
		return
	}
	if f.redirect != "" && key == "GET /me/player" {
		http.Redirect(w, r, f.redirect+"/v1/me/player", http.StatusFound)
		return
	}
	if st, ok := f.status[key]; ok {
		if st == 429 {
			w.Header().Set("Retry-After", f.retry)
		}
		if b, ok := f.bodies[key]; ok {
			w.WriteHeader(st)
			io.WriteString(w, b)
			return
		}
		if st == 204 {
			w.WriteHeader(204)
			return
		}
		f.jsonErr(w, st, "forced", "")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch key {
	case "GET /me":
		json.NewEncoder(w).Encode(f.user)
	case "GET /me/player":
		if f.player == "" {
			w.WriteHeader(204)
			return
		}
		io.WriteString(w, f.player)
	case "GET /me/player/devices":
		json.NewEncoder(w).Encode(map[string]any{"devices": f.devices})
	case "GET /me/playlists":
		items := []any{nil}
		for _, p := range f.playlists {
			items = append(items, p)
		}
		off, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		next := ""
		if off+50 < len(f.playlists) {
			next = "more"
		}
		json.NewEncoder(w).Encode(map[string]any{"items": items, "next": next})
	case "PUT /me/player/play", "PUT /me/player/pause", "POST /me/player/next", "POST /me/player/previous",
		"PUT /me/player/volume", "PUT /me/player/shuffle", "PUT /me/player/repeat", "PUT /me/player":
		w.WriteHeader(204)
	default:
		f.jsonErr(w, 404, "no such endpoint", "")
	}
}

func (f *fakeSpotify) token(w http.ResponseWriter, r *http.Request, c call) {
	form, _ := parseForm(c.Body)
	w.Header().Set("Content-Type", "application/json")
	fail := func(code string) {
		w.WriteHeader(400)
		fmt.Fprintf(w, `{"error":%q,"error_description":"nope"}`, code)
	}
	if f.tokenErr != "" {
		fail(f.tokenErr)
		return
	}
	if form["client_id"] != testClientID {
		fail("invalid_client")
		return
	}
	resp := map[string]any{"token_type": "Bearer", "expires_in": f.expiresIn, "scope": f.scope}
	switch form["grant_type"] {
	case "authorization_code":
		sum := sha256.Sum256([]byte(form["code_verifier"]))
		if form["code"] != f.codeOK || form["redirect_uri"] != redirectURI ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge {
			fail("invalid_grant")
			return
		}
		resp["refresh_token"] = f.refreshOK
	case "refresh_token":
		if f.revoked || !f.refreshValid(form["refresh_token"]) {
			fail("invalid_grant")
			return
		}
		if f.rotate != "" {
			resp["refresh_token"] = f.rotate
			f.refreshOK = f.rotate
			f.rotate = ""
		}
	default:
		fail("unsupported_grant_type")
		return
	}
	f.accessSeq++
	tok := fmt.Sprintf("%s-%d", secretAccess, f.accessSeq)
	f.valid[tok] = true
	resp["access_token"] = tok
	json.NewEncoder(w).Encode(resp)
}

func parseForm(body string) (map[string]string, error) {
	q, err := url.ParseQuery(body)
	out := map[string]string{}
	for k, v := range q {
		out[k] = v[0]
	}
	return out, err
}

// --- sink -----------------------------------------------------------------------

type stateRec struct {
	avail    pluginsdk.Availability
	reason   string
	reported string
}

type fakeSink struct {
	mu      sync.Mutex
	devices map[string]pluginsdk.Device
	upserts int
	removed []string
	states  map[string]stateRec
	logs    []string
	warns   int
}

func newSink() *fakeSink {
	return &fakeSink{devices: map[string]pluginsdk.Device{}, states: map[string]stateRec{}}
}

func (s *fakeSink) UpsertDevice(d pluginsdk.Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.devices[d.ExternalID] = d
	s.upserts++
	return nil
}

func (s *fakeSink) RemoveDevice(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.devices, id)
	s.removed = append(s.removed, id)
	return nil
}

func (s *fakeSink) StateWithReason(id string, a pluginsdk.Availability, reason string, rep any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, _ := json.Marshal(rep)
	s.states[id] = stateRec{a, reason, string(b)}
	return nil
}

func (s *fakeSink) Logf(level, format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if level == "warn" || level == "error" {
		s.warns++
	}
	s.logs = append(s.logs, level+": "+fmt.Sprintf(format, args...))
}

func (s *fakeSink) state(id string) stateRec {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.states[id]
}

func (s *fakeSink) value(id string) map[string]any {
	var m map[string]any
	_ = json.Unmarshal([]byte(s.state(id).reported), &m)
	return m
}

func (s *fakeSink) everything() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, _ := json.Marshal(s.states)
	d, _ := json.Marshal(s.devices)
	return strings.Join(s.logs, "\n") + string(b) + string(d)
}

// --- rig ---------------------------------------------------------------------------

type rig struct {
	t   *testing.T
	f   *fakeSpotify
	out *fakeSink
	h   *handler
	dir string
	ctx context.Context
}

const nowPlayingJSON = `{
 "device": {"id":"dev1","name":"Kitchen","type":"Speaker","is_active":true,"volume_percent":35,"supports_volume":true},
 "shuffle_state": true, "repeat_state": "context", "is_playing": true, "progress_ms": 61500,
 "item": {"type":"track","name":"Song A","duration_ms":200000,
   "album":{"name":"Album A","images":[{"url":"https://img/640","width":640},{"url":"https://img/300","width":300},{"url":"https://img/64","width":64}]},
   "artists":[{"name":"Artist 1"},{"name":"Artist 2"}]},
 "context": {"type":"playlist","uri":"spotify:playlist:pl2"}
}`

func newRig(t *testing.T) *rig {
	t.Helper()
	f := newFake(t)
	f.devices = []connectDevice{{ID: "dev1", Name: "Kitchen"}, {ID: "dev2", Name: "Phone"}}
	f.playlists = []playlist{{ID: "pl1", Name: "Morning"}, {ID: "pl2", Name: "Evening"}}
	out := newSink()
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h := &handler{hc: newHTTPClient(), apiBase: f.apiBase(), authBase: f.srv.URL, dataDir: dir, manual: true, settle: 1}
	h.locale = "en"
	if err := h.start(ctx, out, nil); err != nil {
		t.Fatal(err)
	}
	return &rig{t: t, f: f, out: out, h: h, dir: dir, ctx: ctx}
}

// login runs the complete sign-in of the fake user and returns the result.
func (g *rig) login() map[string]any {
	g.t.Helper()
	raw, err := g.h.Action(g.ctx, "begin", json.RawMessage(`{"client_id":"`+testClientID+`"}`))
	if err != nil {
		g.t.Fatal(err)
	}
	var b struct {
		Session      string `json:"session"`
		AuthorizeURL string `json:"authorize_url"`
	}
	json.Unmarshal(raw, &b)
	ch := between(b.AuthorizeURL, "code_challenge=", "&")
	g.f.mu.Lock()
	g.f.challenge = ch
	g.f.mu.Unlock()
	pasted := redirectURI + "?code=" + secretCode + "&state=" + b.Session
	res, err := g.h.Action(g.ctx, "finish", mustJSON(map[string]string{"session": b.Session, "redirect_url": pasted}))
	if err != nil {
		g.t.Fatal(err)
	}
	var m map[string]any
	json.Unmarshal(res, &m)
	return m
}

func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	s = s[i+len(a):]
	if j := strings.Index(s, b); j >= 0 {
		s = s[:j]
	}
	return s
}

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func (g *rig) runner() *runner {
	g.t.Helper()
	rs := g.h.runners()
	if len(rs) != 1 {
		g.t.Fatalf("%d runners", len(rs))
	}
	return rs[0]
}

func (g *rig) poll() {
	g.t.Helper()
	g.runner().poll(g.ctx)
}

// codeOf is the error code of a command or action error.
func codeOf(err error) string {
	if err == nil {
		return ""
	}
	var pe *pluginsdk.Error
	if asError(err, &pe) {
		return pe.Code
	}
	return err.Error()
}

func asError(err error, target **pluginsdk.Error) bool {
	e, ok := err.(*pluginsdk.Error)
	if ok {
		*target = e
	}
	return ok
}

func (f *fakeSpotify) refreshValid(tok string) bool {
	if tok == f.refreshOK {
		return true
	}
	for _, v := range f.alsoOK {
		if v == tok {
			return true
		}
	}
	return false
}
