package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Code-Sphere-Development/HomeSphere/sdk/go/pluginsdk"
)

// assertNoSecrets: no token, code or verifier in anything the plugin sent.
func assertNoSecrets(t *testing.T, g *rig, extra ...string) {
	t.Helper()
	all := g.out.everything() + strings.Join(extra, "\n")
	for _, s := range []string{secretAccess, secretRefr, secretCode, "rotated-refresh"} {
		if strings.Contains(all, s) {
			t.Errorf("a secret (%s…) leaked into logs, states, devices or results", s[:8])
		}
	}
}

func TestPKCEVector(t *testing.T) {
	// RFC 7636 appendix B.
	if got := pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Errorf("challenge = %s", got)
	}
	v, c, err := newPKCE()
	if err != nil || len(v) != 64 || c != pkceChallenge(v) {
		t.Errorf("verifier %q (%d) challenge %q err %v", v, len(v), c, err)
	}
	v2, _, _ := newPKCE()
	if v == v2 {
		t.Error("verifiers repeat")
	}
}

func TestParseCallback(t *testing.T) {
	tests := []struct {
		in, code, state, oerr string
		bad                   bool
	}{
		{in: redirectURI + "?code=abc&state=xyz", code: "abc", state: "xyz"},
		{in: "  " + redirectURI + "?code=abc&state=xyz\n", code: "abc", state: "xyz"},
		{in: "?code=abc&state=xyz", code: "abc", state: "xyz"},
		{in: "code=abc&state=xyz", code: "abc", state: "xyz"},
		{in: redirectURI + "?error=access_denied&state=xyz", state: "xyz", oerr: "access_denied"},
		{in: "", bad: true},
		{in: redirectURI, bad: true},
		{in: redirectURI + "?error=access_denied", bad: true},
		{in: "abcdef", bad: true},
		{in: redirectURI + "?code=abc&state=", bad: true},
		{in: redirectURI + "?code=abc", bad: true},
		{in: "http://evil.example/callback?code=abc&state=xyz", bad: true},
		{in: "https://127.0.0.1:8888/callback?code=abc&state=xyz", bad: true},
		{in: "http://127.0.0.1:8888/other?code=abc&state=xyz", bad: true},
		{in: redirectURI + "?code=" + strings.Repeat("a", maxCodeLen+1) + "&state=x", bad: true},
		{in: strings.Repeat("a", maxPasteLen+1), bad: true},
	}
	for _, tt := range tests {
		code, state, oerr, err := parseCallback(tt.in)
		if (err != nil) != tt.bad || code != tt.code || state != tt.state || oerr != tt.oerr {
			t.Errorf("%.40q: %q %q %q %v", tt.in, code, state, oerr, err)
		}
		if err != nil && errCode(err) != "bad_callback" {
			t.Errorf("code %q", errCode(err))
		}
	}
}

func TestAuthorizeURL(t *testing.T) {
	g := newRig(t)
	raw, err := g.h.Action(g.ctx, "begin", json.RawMessage(`{"client_id":"`+strings.ToUpper(testClientID)+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	var b struct{ Session, AuthorizeURL, RedirectURI string }
	_ = json.Unmarshal(raw, &struct {
		S *string `json:"session"`
		A *string `json:"authorize_url"`
		R *string `json:"redirect_uri"`
	}{&b.Session, &b.AuthorizeURL, &b.RedirectURI})
	for _, want := range []string{g.f.srv.URL + "/authorize?", "response_type=code", "client_id=" + testClientID,
		"code_challenge_method=S256", "redirect_uri=http%3A%2F%2F127.0.0.1%3A8888%2Fcallback", "state=" + b.Session,
		"user-modify-playback-state", "playlist-read-private"} {
		if !strings.Contains(strings.ReplaceAll(b.AuthorizeURL, "+", " "), strings.ReplaceAll(want, "+", " ")) {
			t.Errorf("authorize URL lacks %q: %s", want, b.AuthorizeURL)
		}
	}
	if strings.Contains(b.AuthorizeURL, "code_verifier") || strings.Contains(string(raw), "verifier") {
		t.Error("the verifier is part of the result")
	}
	if b.RedirectURI != redirectURI {
		t.Errorf("redirect %q", b.RedirectURI)
	}
	for _, bad := range []string{``, `{}`, `{"client_id":"short"}`, `{"client_id":"` + strings.Repeat("z", 32) + `"}`} {
		if _, err := g.h.Action(g.ctx, "begin", json.RawMessage(bad)); codeOf(err) != "invalid_client_id" {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestLoginStoresAccountAndStartsDevice(t *testing.T) {
	g := newRig(t)
	g.f.player = nowPlayingJSON
	res := g.login()
	if res["id"] != "alice" || res["name"] != "Alice" || res["product"] != "premium" || res["replaced"] != false {
		t.Errorf("result = %v", res)
	}
	// Persistence: file mode, content, round trip.
	path := filepath.Join(g.dir, accountsFile)
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode().Perm())
	}
	got, err := store{g.dir}.load()
	if err != nil || len(got) != 1 || got[0].Refresh != secretRefr || got[0].ClientID != testClientID || got[0].ID != "alice" {
		t.Errorf("stored = %+v, %v", got, err)
	}
	// The token request carried the PKCE verifier and no secret.
	tok := g.f.callsTo("POST", "/api/token")
	if len(tok) != 1 || !strings.Contains(tok[0].Body, "code_verifier=") || strings.Contains(tok[0].Body, "client_secret") {
		t.Errorf("token calls: %+v", tok)
	}
	g.poll()
	if _, ok := g.out.devices["spotify-alice"]; !ok {
		t.Fatalf("no device: %v", g.out.devices)
	}
	assertNoSecrets(t, g, string(mustJSON(res)))
	// A new instance reads the account and polls without a new login.
	out2 := newSink()
	h2 := &handler{hc: newHTTPClient(), apiBase: g.f.apiBase(), authBase: g.f.srv.URL, dataDir: g.dir, manual: true, settle: 1}
	if err := h2.start(g.ctx, out2, nil); err != nil {
		t.Fatal(err)
	}
	r2 := h2.runners()
	if len(r2) != 1 {
		t.Fatalf("%d runners after restart", len(r2))
	}
	r2[0].poll(g.ctx)
	if out2.value("spotify-alice-title")["value"] != "Song A" {
		t.Errorf("after restart: %v", out2.states)
	}
}

func TestLoginErrors(t *testing.T) {
	begin := func(g *rig) (session, challenge string) {
		raw, err := g.h.Action(g.ctx, "begin", json.RawMessage(`{"client_id":"`+testClientID+`"}`))
		if err != nil {
			t.Fatal(err)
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
		return b.Session, ch
	}
	finish := func(g *rig, session, pasted string) error {
		_, err := g.h.Action(g.ctx, "finish", mustJSON(map[string]string{"session": session, "redirect_url": pasted}))
		return err
	}
	tests := []struct {
		name  string
		setup func(g *rig)
		paste func(session string) string
		want  string
	}{
		{"garbage", nil, func(string) string { return "hello" }, "bad_callback"},
		{"other session state", nil, func(string) string { return redirectURI + "?code=" + secretCode + "&state=other" }, "state_mismatch"},
		{"access denied", nil, func(s string) string { return redirectURI + "?error=access_denied&state=" + s }, "access_denied"},
		{"other oauth error", nil, func(s string) string { return redirectURI + "?error=server_error&state=" + s }, "auth_failed"},
		{"error answer without state", nil, func(string) string { return redirectURI + "?error=access_denied" }, "bad_callback"},
		{"code without state", nil, func(string) string { return redirectURI + "?code=" + secretCode }, "bad_callback"},
		{"wrong code", nil, func(s string) string { return redirectURI + "?code=nope&state=" + s }, "invalid_code"},
		{"wrong client id", func(g *rig) { g.f.tokenErr = "invalid_client" }, func(s string) string { return redirectURI + "?code=" + secretCode + "&state=" + s }, "invalid_client"},
		{"scope missing", func(g *rig) { g.f.scope = "user-read-playback-state" }, func(s string) string { return redirectURI + "?code=" + secretCode + "&state=" + s }, "scope_missing"},
		{"dev mode user not registered", func(g *rig) {
			g.f.status["GET /me"] = 403
			g.f.bodies["GET /me"] = `{"error":{"status":403,"message":"User not registered in the Developer Dashboard"}}`
		}, func(s string) string { return redirectURI + "?code=" + secretCode + "&state=" + s }, "forbidden"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := newRig(t)
			if tt.setup != nil {
				tt.setup(g)
			}
			s, _ := begin(g)
			err := finish(g, s, tt.paste(s))
			if codeOf(err) != tt.want {
				t.Fatalf("error = %v, want %s", err, tt.want)
			}
			if len(g.h.runners()) != 0 {
				t.Error("an account was started")
			}
			if _, err := os.Stat(filepath.Join(g.dir, accountsFile)); err == nil {
				t.Error("an account file was written")
			}
			assertNoSecrets(t, g, err.Error())
		})
	}
	t.Run("unknown session", func(t *testing.T) {
		g := newRig(t)
		if err := finish(g, "nope", redirectURI+"?code=x&state=nope"); codeOf(err) != "no_session" {
			t.Errorf("%v", err)
		}
	})
	t.Run("code is single use", func(t *testing.T) {
		g := newRig(t)
		s, _ := begin(g)
		if err := finish(g, s, redirectURI+"?code=nope&state="+s); codeOf(err) != "invalid_code" {
			t.Fatal(err)
		}
		if err := finish(g, s, redirectURI+"?code="+secretCode+"&state="+s); codeOf(err) != "no_session" {
			t.Errorf("second try: %v", err)
		}
	})
	t.Run("session expires", func(t *testing.T) {
		g := newRig(t)
		now := time.Now()
		g.h.now = func() time.Time { return now }
		s, _ := begin(g)
		g.h.now = func() time.Time { return now.Add(sessionTTL + time.Second) }
		if err := finish(g, s, redirectURI+"?code="+secretCode+"&state="+s); codeOf(err) != "no_session" {
			t.Errorf("%v", err)
		}
	})
	t.Run("session count is limited", func(t *testing.T) {
		g := newRig(t)
		for i := 0; i < maxSessions+5; i++ {
			begin(g)
		}
		g.h.mu.Lock()
		n := len(g.h.pending)
		g.h.mu.Unlock()
		if n > maxSessions {
			t.Errorf("%d sessions", n)
		}
	})
}

func TestLoginTwiceReplacesAccount(t *testing.T) {
	g := newRig(t)
	g.login()
	g.f.mu.Lock()
	g.f.refreshOK = "ANOTHER-REFRESH"
	g.f.mu.Unlock()
	res := g.login()
	if res["replaced"] != true {
		t.Errorf("result = %v", res)
	}
	got, _ := store{g.dir}.load()
	if len(got) != 1 || got[0].Refresh != "ANOTHER-REFRESH" {
		t.Errorf("stored = %+v", got)
	}
	if len(g.h.runners()) != 1 {
		t.Error("runners")
	}
}

func TestPollMapsNowPlaying(t *testing.T) {
	g := newRig(t)
	g.f.player = nowPlayingJSON
	g.login()
	g.poll()
	p := g.out.value("spotify-alice-player")
	if p["on"] != true || p["playing"] != true || p["title"] != "Song A" || p["artist"] != "Artist 1, Artist 2" ||
		p["album"] != "Album A" || p["cover_url"] != "https://img/640" || p["progress_ms"] != 61500.0 ||
		p["duration_ms"] != 200000.0 || p["volume"] != 35.0 || p["device"] != "Kitchen" || p["media_type"] != "track" {
		t.Errorf("player = %v", p)
	}
	checks := map[string]string{
		"spotify-alice-shuffle":  `{"on":true}`,
		"spotify-alice-repeat":   `{"option":"context"}`,
		"spotify-alice-device":   `{"option":"dev1"}`,
		"spotify-alice-playlist": `{"option":"pl2"}`,
		"spotify-alice-title":    `{"value":"Song A"}`,
		"spotify-alice-artist":   `{"value":"Artist 1, Artist 2"}`,
		"spotify-alice-album":    `{"value":"Album A"}`,
		"spotify-alice-progress": `{"value":61}`,
		"spotify-alice-duration": `{"value":200}`,
		"spotify-alice-product":  `{"value":"premium"}`,
	}
	for id, want := range checks {
		if st := g.out.state(id); st.reported != want || st.avail != pluginsdk.Available {
			t.Errorf("%s = %+v, want %s", id, st, want)
		}
	}
	dev := g.out.devices["spotify-alice"]
	if dev.Name != "Spotify – Alice" || dev.Manufacturer != "Spotify" {
		t.Errorf("device = %+v", dev)
	}
	types := map[string]string{}
	for _, c := range dev.Capabilities {
		types[c.Key] = c.Type
		if c.ExternalID != "spotify-alice-"+c.Key {
			t.Errorf("ext id %s", c.ExternalID)
		}
	}
	for k, want := range map[string]string{"player": "media_player", "shuffle": "switch", "repeat": "select", "device": "select",
		"playlist": "select", "title": "sensor", "progress": "sensor"} {
		if types[k] != want {
			t.Errorf("%s is %s", k, types[k])
		}
	}
	for _, c := range dev.Capabilities {
		if c.Key == "playlist" {
			opts, _ := c.Attributes["options"].([]string)
			labels, _ := c.Attributes["value_labels"].(map[string]string)
			if strings.Join(opts, ",") != "none,pl1,pl2" || labels["pl1"] != "Morning" || labels["none"] != "No playlist" {
				t.Errorf("playlist attributes = %v", c.Attributes)
			}
		}
		if c.Key == "device" {
			opts, _ := c.Attributes["options"].([]string)
			labels, _ := c.Attributes["value_labels"].(map[string]string)
			if strings.Join(opts, ",") != "none,dev1,dev2" || labels["dev2"] != "Phone" {
				t.Errorf("device attributes = %v", c.Attributes)
			}
		}
		if (c.Key == "progress" || c.Key == "cover" || c.Key == "product") && !c.Diagnostic {
			t.Errorf("%s is not diagnostic", c.Key)
		}
	}
	// An unchanged poll sends nothing new.
	before := g.out.upserts
	g.poll()
	if g.out.upserts != before {
		t.Error("the device was reported again without a change")
	}
	assertNoSecrets(t, g)
}

func TestPollEpisodeIdleAndForeignContext(t *testing.T) {
	g := newRig(t)
	g.login()
	g.poll() // 204: no active device
	p := g.out.value("spotify-alice-player")
	if p["on"] != false || p["title"] != "" {
		t.Errorf("idle player = %v", p)
	}
	if st := g.out.state("spotify-alice-device"); st.reported != `{"option":"none"}` || st.avail != pluginsdk.Available {
		t.Errorf("device = %+v", st)
	}
	g.f.mu.Lock()
	g.f.player = `{"device":{"id":"dev2","name":"Phone","is_active":true,"volume_percent":10},"is_playing":false,"repeat_state":"track",
	  "item":{"type":"episode","name":"Episode 7","duration_ms":3600000,"images":[{"url":"https://ep/300","width":300}],
	  "show":{"name":"The Show","publisher":"Pub","images":[{"url":"https://show/64","width":64}]}},
	  "context":{"type":"playlist","uri":"spotify:playlist:someone-elses"},"progress_ms":1000}`
	g.f.mu.Unlock()
	g.poll()
	p = g.out.value("spotify-alice-player")
	if p["title"] != "Episode 7" || p["artist"] != "Pub" || p["album"] != "The Show" || p["cover_url"] != "https://ep/300" || p["media_type"] != "episode" || p["on"] != false {
		t.Errorf("episode = %v", p)
	}
	if g.out.state("spotify-alice-playlist").reported != `{"option":"none"}` {
		t.Errorf("foreign playlist = %v", g.out.state("spotify-alice-playlist"))
	}
	if g.out.state("spotify-alice-repeat").reported != `{"option":"track"}` {
		t.Error("repeat")
	}
}

func TestCommands(t *testing.T) {
	g := newRig(t)
	g.f.player = nowPlayingJSON
	g.login()
	g.poll()
	cap := func(k string) string { return "spotify-alice-" + k }
	type step struct {
		key, name string
		args      map[string]any
		method    string
		path      string
		query     map[string]string
		body      string
	}
	steps := []step{
		{"player", "pause", nil, "PUT", "/me/player/pause", nil, ""},
		{"player", "turn_off", nil, "PUT", "/me/player/pause", nil, ""},
		{"player", "next", nil, "POST", "/me/player/next", nil, ""},
		{"player", "previous", nil, "POST", "/me/player/previous", nil, ""},
		{"player", "set_volume", map[string]any{"value": 42.0}, "PUT", "/me/player/volume", map[string]string{"volume_percent": "42"}, ""},
		{"shuffle", "turn_off", nil, "PUT", "/me/player/shuffle", map[string]string{"state": "false"}, ""},
		{"shuffle", "turn_on", nil, "PUT", "/me/player/shuffle", map[string]string{"state": "true"}, ""},
		{"shuffle", "toggle", nil, "PUT", "/me/player/shuffle", map[string]string{"state": "false"}, ""}, // shuffle is on in the state
		{"repeat", "select_option", map[string]any{"option": "track"}, "PUT", "/me/player/repeat", map[string]string{"state": "track"}, ""},
		{"device", "select_option", map[string]any{"option": "dev2"}, "PUT", "/me/player", nil, `{"device_ids":["dev2"],"play":true}`},
		{"playlist", "select_option", map[string]any{"option": "pl1"}, "PUT", "/me/player/play", nil, `{"context_uri":"spotify:playlist:pl1"}`},
	}
	for _, s := range steps {
		before := len(g.f.callsTo(s.method, s.path))
		if err := g.h.Command(g.ctx, cap(s.key), s.name, s.args); err != nil {
			t.Errorf("%s %s: %v", s.key, s.name, err)
			continue
		}
		cs := g.f.callsTo(s.method, s.path)
		if len(cs) != before+1 {
			t.Errorf("%s %s: %d calls to %s %s", s.key, s.name, len(cs)-before, s.method, s.path)
			continue
		}
		c := cs[len(cs)-1]
		for k, v := range s.query {
			if c.Query[k] != v {
				t.Errorf("%s %s: query %s = %q, want %q", s.key, s.name, k, c.Query[k], v)
			}
		}
		if s.body != "" && c.Body != s.body {
			t.Errorf("%s %s: body %s, want %s", s.key, s.name, c.Body, s.body)
		}
		if !strings.HasPrefix(c.Auth, "Bearer "+secretAccess) {
			t.Errorf("%s %s: authorization %q", s.key, s.name, c.Auth)
		}
	}
	// The state was read again after every command.
	if n := len(g.f.callsTo("GET", "/me/player")); n < len(steps) {
		t.Errorf("%d state reads for %d commands", n, len(steps))
	}
	// Invalid input never reaches Spotify.
	n := g.f.countCalls()
	bad := []step{
		{key: "player", name: "set_volume", args: map[string]any{"value": 101.0}},
		{key: "player", name: "set_volume", args: map[string]any{"value": "loud"}},
		{key: "player", name: "dance"},
		{key: "repeat", name: "select_option", args: map[string]any{"option": "forever"}},
		{key: "device", name: "select_option", args: map[string]any{"option": "none"}},
		{key: "device", name: "select_option", args: map[string]any{"option": "ghost"}},
		{key: "playlist", name: "select_option", args: map[string]any{"option": "../../me"}},
		{key: "title", name: "turn_on"},
	}
	for _, s := range bad {
		if err := g.h.Command(g.ctx, cap(s.key), s.name, s.args); err == nil {
			t.Errorf("%s %s %v accepted", s.key, s.name, s.args)
		}
	}
	if g.f.countCalls() != n {
		t.Error("an invalid command reached Spotify")
	}
	if err := g.h.Command(g.ctx, "spotify-bob-player", "play", nil); err == nil {
		t.Error("unknown account accepted")
	}
	assertNoSecrets(t, g)
}

func TestPauseWhenPausedIsNoCall(t *testing.T) {
	g := newRig(t)
	g.f.player = strings.Replace(nowPlayingJSON, `"is_playing": true`, `"is_playing": false`, 1)
	g.login()
	g.poll()
	if err := g.h.Command(g.ctx, "spotify-alice-player", "pause", nil); err != nil {
		t.Fatal(err)
	}
	if n := len(g.f.callsTo("PUT", "/me/player/pause")); n != 0 {
		t.Errorf("%d pause calls", n)
	}
}

func TestPlayWithoutActiveDeviceUsesKnownDevice(t *testing.T) {
	g := newRig(t)
	g.login()
	g.poll() // 204: nothing active; devices known
	if err := g.h.Command(g.ctx, "spotify-alice-player", "play", nil); err != nil {
		t.Fatal(err)
	}
	cs := g.f.callsTo("PUT", "/me/player/play")
	if len(cs) != 1 || cs[0].Query["device_id"] != "dev1" {
		t.Errorf("play calls: %+v", cs)
	}
	// Spotify answering NO_ACTIVE_DEVICE for a command that cannot choose a device.
	g.f.mu.Lock()
	g.f.status["POST /me/player/next"] = 404
	g.f.bodies["POST /me/player/next"] = `{"error":{"status":404,"message":"Player command failed: No active device found","reason":"NO_ACTIVE_DEVICE"}}`
	g.f.mu.Unlock()
	if err := g.h.Command(g.ctx, "spotify-alice-player", "next", nil); codeOf(err) != "no_active_device" {
		t.Errorf("next: %v", err)
	}
}

func TestPremiumRequired(t *testing.T) {
	// Spotify answers 403 PREMIUM_REQUIRED for a free account.
	g := newRig(t)
	g.f.player = nowPlayingJSON
	g.login()
	g.poll()
	g.f.mu.Lock()
	g.f.status["POST /me/player/next"] = 403
	g.f.bodies["POST /me/player/next"] = `{"error":{"status":403,"message":"Player command failed: Premium required","reason":"PREMIUM_REQUIRED"}}`
	g.f.mu.Unlock()
	if err := g.h.Command(g.ctx, "spotify-alice-player", "next", nil); codeOf(err) != "premium_required" {
		t.Errorf("error = %v", err)
	}
	// A free account is recognised from the profile: no command call at all.
	g2 := newRig(t)
	g2.f.user.Product = "free"
	g2.f.player = nowPlayingJSON
	g2.login()
	g2.poll()
	if st := g2.out.state("spotify-alice-product"); st.reported != `{"value":"free"}` {
		t.Errorf("product = %v", st)
	}
	if st := g2.out.state("spotify-alice-title"); st.reported != `{"value":"Song A"}` {
		t.Errorf("a free account still shows what plays: %v", st)
	}
	n := g2.f.countCalls()
	if err := g2.h.Command(g2.ctx, "spotify-alice-player", "play", nil); codeOf(err) != "premium_required" {
		t.Errorf("free: %v", err)
	}
	if g2.f.countCalls() != n {
		t.Error("a command was sent for a free account")
	}
}

func TestRateLimit(t *testing.T) {
	g := newRig(t)
	g.f.player = nowPlayingJSON
	g.login()
	g.poll()
	r := g.runner()
	clock := time.Now()
	r.api.now = func() time.Time { return clock }
	g.f.mu.Lock()
	g.f.status["GET /me/player"] = 429
	g.f.retry = "7"
	g.f.mu.Unlock()
	warns := g.out.warns
	_, err := r.poll(g.ctx)
	var ae *apiError
	if code := errCode(err); code != "rate_limited" {
		t.Fatalf("error = %v", err)
	}
	ae = err.(*apiError)
	if ae.RetryAfter != 7*time.Second {
		t.Errorf("retry after %v", ae.RetryAfter)
	}
	// The capabilities stay available with their last state, and no request goes out while blocked.
	if st := g.out.state("spotify-alice-title"); st.avail != pluginsdk.Available || st.reported != `{"value":"Song A"}` {
		t.Errorf("title = %+v", st)
	}
	n := g.f.countCalls()
	for i := 0; i < 3; i++ {
		r.poll(g.ctx)
	}
	if err := g.h.Command(g.ctx, "spotify-alice-player", "next", nil); codeOf(err) != "rate_limited" {
		t.Errorf("command: %v", err)
	}
	if g.f.countCalls() != n {
		t.Errorf("%d requests while rate limited", g.f.countCalls()-n)
	}
	if g.out.warns != warns+1 {
		t.Errorf("%d warnings for one rate limit", g.out.warns-warns)
	}
	// After the wait it works again.
	clock = clock.Add(8 * time.Second)
	g.f.mu.Lock()
	delete(g.f.status, "GET /me/player")
	g.f.mu.Unlock()
	if _, err := r.poll(g.ctx); err != nil {
		t.Errorf("after the wait: %v", err)
	}
	// A huge or odd Retry-After is capped / defaulted.
	if d := retryAfter(map[string][]string{"Retry-After": {"999999"}}); d != maxRetry {
		t.Errorf("cap %v", d)
	}
	if d := retryAfter(map[string][]string{"Retry-After": {"soon"}}); d != defaultRetry {
		t.Errorf("default %v", d)
	}
}

func TestTokenRefreshRotationAndExpiry(t *testing.T) {
	g := newRig(t)
	g.f.player = nowPlayingJSON
	g.login()
	r := g.runner()
	// A token that is about to expire is replaced before the request.
	g.f.mu.Lock()
	g.f.expiresIn = 30
	g.f.mu.Unlock()
	g.f.mu.Lock()
	g.f.rotate = "rotated-refresh"
	g.f.mu.Unlock()
	r.api.mu.Lock()
	r.api.access = ""
	r.api.mu.Unlock()
	g.poll()
	g.poll() // the 30 s token is within the skew: refreshed again
	if n := len(g.f.callsTo("POST", "/api/token")); n < 3 {
		t.Errorf("%d token calls", n)
	}
	got, _ := store{g.dir}.load()
	if len(got) != 1 || got[0].Refresh != "rotated-refresh" {
		t.Errorf("the rotated token was not stored: %+v", got)
	}
	// An access token that was revoked (401) is refreshed once and the call repeats.
	g.f.mu.Lock()
	g.f.expiresIn = 3600
	g.f.mu.Unlock()
	g.poll() // a long-lived token
	g.f.mu.Lock()
	g.f.unauth = 1
	g.f.mu.Unlock()
	before := len(g.f.callsTo("POST", "/api/token"))
	g.poll()
	if len(g.f.callsTo("POST", "/api/token")) != before+1 {
		t.Error("no refresh after 401")
	}
	if g.out.state("spotify-alice-title").avail != pluginsdk.Available {
		t.Error("unavailable after a recoverable 401")
	}
	assertNoSecrets(t, g)
}

func TestRevokedSignInMarksUnavailable(t *testing.T) {
	g := newRig(t)
	g.f.player = nowPlayingJSON
	g.login()
	g.poll()
	g.f.mu.Lock()
	g.f.revoked = true
	g.f.mu.Unlock()
	r := g.runner()
	r.api.mu.Lock()
	r.api.access = ""
	r.api.mu.Unlock()
	warns := g.out.warns
	_, err := r.poll(g.ctx)
	if errCode(err) != "auth_expired" {
		t.Fatalf("error = %v", err)
	}
	r.poll(g.ctx)
	for _, k := range capKeys {
		st := g.out.state("spotify-alice-" + k)
		if st.avail != pluginsdk.Unavailable || st.reason != "Sign-in required" {
			t.Errorf("%s = %+v", k, st)
		}
	}
	if g.out.warns != warns+1 {
		t.Errorf("%d warnings", g.out.warns-warns)
	}
	if info := r.info(); info["status"] != "reauth_required" {
		t.Errorf("info = %v", info)
	}
	// Logging in again with the same account repairs it.
	g.f.mu.Lock()
	g.f.revoked = false
	g.f.mu.Unlock()
	g.login()
	g.poll()
	if g.out.state("spotify-alice-title").avail != pluginsdk.Available {
		t.Error("still unavailable after the new sign-in")
	}
	assertNoSecrets(t, g)
}

func TestUnreachableSpotify(t *testing.T) {
	g := newRig(t)
	g.f.player = nowPlayingJSON
	g.login()
	g.poll()
	g.f.srv.Close()
	r := g.runner()
	warns := g.out.warns
	for i := 0; i < 3; i++ {
		if _, err := r.poll(g.ctx); errCode(err) != "unavailable" {
			t.Fatalf("error = %v", err)
		}
	}
	if st := g.out.state("spotify-alice-player"); st.avail != pluginsdk.Unavailable || st.reason != pluginsdk.ReasonNoResponse || st.reported != "null" {
		t.Errorf("player = %+v", st)
	}
	if g.out.warns != warns+1 {
		t.Errorf("%d warnings for one outage", g.out.warns-warns)
	}
	if err := g.h.Command(g.ctx, "spotify-alice-player", "play", nil); err != pluginsdk.ErrUnavailable {
		t.Errorf("command = %v", err)
	}
}

func TestMultipleAccountsAndRemove(t *testing.T) {
	g := newRig(t)
	g.f.player = nowPlayingJSON
	g.login()
	g.f.mu.Lock()
	g.f.user = profile{ID: "bob", DisplayName: "bob the builder", Product: "premium"}
	g.f.alsoOK = []string{secretRefr}
	g.f.refreshOK = "BOB-REFRESH"
	g.f.mu.Unlock()
	g.login()
	rs := g.h.runners()
	if len(rs) != 2 {
		t.Fatalf("%d runners", len(rs))
	}
	for _, r := range rs {
		r.poll(g.ctx)
	}
	for _, id := range []string{"spotify-alice", "spotify-bob"} {
		if _, ok := g.out.devices[id]; !ok {
			t.Errorf("no device %s", id)
		}
	}
	// A command goes to the account the capability belongs to.
	g.f.mu.Lock()
	g.f.calls = nil
	g.f.mu.Unlock()
	if err := g.h.Command(g.ctx, "spotify-bob-player", "next", nil); err != nil {
		t.Fatal(err)
	}
	if cs := g.f.callsTo("POST", "/me/player/next"); len(cs) != 1 {
		t.Errorf("calls %+v", cs)
	}
	// The overview is sorted by name (case-insensitive) and holds no secret.
	raw, err := g.h.Action(g.ctx, "list", nil)
	if err != nil {
		t.Fatal(err)
	}
	var l struct {
		Accounts []struct{ ID, Name string } `json:"accounts"`
		ClientID string                      `json:"client_id"`
	}
	json.Unmarshal(raw, &l)
	if len(l.Accounts) != 2 || l.Accounts[0].Name != "Alice" || l.Accounts[1].Name != "bob the builder" || l.ClientID != testClientID {
		t.Errorf("list = %s", raw)
	}
	assertNoSecrets(t, g, string(raw), "BOB-REFRESH")
	if strings.Contains(string(raw), "BOB-REFRESH") {
		t.Error("list leaks a token")
	}
	// Removing one account removes its device and its token, the other stays.
	if _, err := g.h.Action(g.ctx, "remove", json.RawMessage(`{"id":"bob"}`)); err != nil {
		t.Fatal(err)
	}
	if len(g.out.removed) != 1 || g.out.removed[0] != "spotify-bob" {
		t.Errorf("removed = %v", g.out.removed)
	}
	got, _ := store{g.dir}.load()
	if len(got) != 1 || got[0].ID != "alice" {
		t.Errorf("stored = %+v", got)
	}
	file, _ := os.ReadFile(filepath.Join(g.dir, accountsFile))
	if strings.Contains(string(file), "BOB-REFRESH") {
		t.Error("the removed account's token is still stored")
	}
	if _, err := g.h.Action(g.ctx, "remove", json.RawMessage(`{"id":"bob"}`)); codeOf(err) != "not_found" {
		t.Errorf("second remove: %v", err)
	}
	if _, err := g.h.Action(g.ctx, "remove", json.RawMessage(`{}`)); codeOf(err) != "invalid_args" {
		t.Errorf("empty remove: %v", err)
	}
	if _, err := g.h.Action(g.ctx, "bogus", nil); codeOf(err) != "unknown_action" {
		t.Errorf("bogus: %v", err)
	}
}

func TestNoRedirectsAndBodyLimit(t *testing.T) {
	g := newRig(t)
	g.f.player = nowPlayingJSON
	g.login()
	other := newFake(t) // another host that must not receive the token
	other.mu.Lock()
	other.valid[secretAccess+"-1"] = true
	other.mu.Unlock()
	g.f.mu.Lock()
	g.f.redirect = other.srv.URL
	g.f.mu.Unlock()
	_, err := g.runner().poll(g.ctx)
	if err == nil {
		t.Error("a redirect was accepted")
	}
	if n := other.countCalls(); n != 0 {
		t.Errorf("the redirect was followed (%d calls, token sent along)", n)
	}
	// A response over the limit does not end up in memory unbounded: it is cut and fails to decode.
	big := strings.Repeat("a", maxBody+10)
	g.f.mu.Lock()
	g.f.redirect = ""
	g.f.player = `{"device":{"id":"d","name":"` + big + `"}}`
	g.f.mu.Unlock()
	if _, err := g.runner().poll(g.ctx); err == nil {
		t.Error("an oversized answer was accepted")
	}
}

func TestStoreProblems(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, accountsFile)
	os.WriteFile(path, []byte(`{"version":1,"accounts":[{"id":"x y","client_id":"`+testClientID+`","refresh_token":"SECRET-IN-FILE"}]}`), 0o600)
	if _, err := (store{dir}).load(); err == nil || strings.Contains(err.Error(), "SECRET-IN-FILE") {
		t.Errorf("invalid entry: %v", err)
	}
	os.WriteFile(path, []byte(`not json SECRET-IN-FILE`), 0o600)
	if _, err := (store{dir}).load(); err == nil || strings.Contains(err.Error(), "SECRET-IN-FILE") {
		t.Errorf("invalid file: %v", err)
	}
	if list, err := (store{t.TempDir()}).load(); err != nil || list != nil {
		t.Errorf("missing file: %v %v", list, err)
	}
	if err := (store{}).save(nil); err == nil {
		t.Error("save without a directory")
	}
	// A broken file does not stop the plugin.
	out := newSink()
	h := &handler{dataDir: dir, manual: true}
	if err := h.start(context.Background(), out, nil); err != nil {
		t.Fatal(err)
	}
	if len(h.runners()) != 0 || out.warns != 1 {
		t.Errorf("runners %d warns %d", len(h.runners()), out.warns)
	}
	if strings.Contains(strings.Join(out.logs, ""), "SECRET-IN-FILE") {
		t.Error("log leaks file content")
	}
}

func TestConfig(t *testing.T) {
	tests := []struct {
		raw  string
		want int
		bad  bool
	}{
		{``, 5, false}, {`null`, 5, false}, {`{}`, 5, false}, {`{"poll_seconds":10}`, 10, false},
		{`{"poll_seconds":1}`, 5, true}, {`{"poll_seconds":61}`, 5, true}, {`{"poll_seconds":"x"}`, 5, true}, {`[`, 5, true},
	}
	for _, tt := range tests {
		c, err := parseConfig(json.RawMessage(tt.raw))
		if (err != nil) != tt.bad || c.PollSeconds != tt.want {
			t.Errorf("%q: %+v %v", tt.raw, c, err)
		}
	}
	if idleEvery(5*time.Second) != 15*time.Second || idleEvery(10*time.Second) != 30*time.Second {
		t.Error("idle interval")
	}
}

func TestNamesGermanAndEnglish(t *testing.T) {
	for k := range capNames {
		de, en := capName("de", k), capName("en", k)
		if de == "" || en == "" {
			t.Errorf("%s: %q %q", k, de, en)
		}
	}
	if capName("de-DE", "shuffle") != "Zufallswiedergabe" || capName("fr", "shuffle") != "Zufallswiedergabe" || capName("en", "shuffle") != "Shuffle" {
		t.Error("locale handling")
	}
	for _, k := range capKeys {
		if _, ok := capNames[k]; !ok {
			t.Errorf("no name for %s", k)
		}
	}
	// The device follows the system language.
	r := newRunner(account{ID: "a", Name: "A"}, newAPIClient(nil, "", "", testClientID, "x"), newSink(), "de")
	names := map[string]string{}
	for _, c := range r.device().Capabilities {
		names[c.Key] = c.Name
	}
	if names["player"] != "Wiedergabe" || names["repeat"] != "Wiederholen" {
		t.Errorf("names = %v", names)
	}
}

func TestStartIsNonBlockingWithLoop(t *testing.T) {
	// The real loop: the plugin reports the device at once and polls on its own.
	f := newFake(t)
	f.player = nowPlayingJSON
	dir := t.TempDir()
	f.mu.Lock()
	f.valid["x"] = true
	f.mu.Unlock()
	if err := (store{dir}).save([]account{{ID: "alice", Name: "Alice", ClientID: testClientID, Refresh: secretRefr}}); err != nil {
		t.Fatal(err)
	}
	out := newSink()
	ctx, cancel := context.WithCancel(context.Background())
	h := &handler{hc: newHTTPClient(), apiBase: f.apiBase(), authBase: f.srv.URL, dataDir: dir, pollEvery: 20 * time.Millisecond, idle: 20 * time.Millisecond}
	if err := h.start(ctx, out, nil); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if out.value("spotify-alice-title")["value"] == "Song A" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if out.value("spotify-alice-title")["value"] != "Song A" {
		t.Fatalf("the loop did not report: %v", out.states)
	}
	cancel() // clean shutdown: the loop ends
	time.Sleep(100 * time.Millisecond)
	n := f.countCalls()
	time.Sleep(150 * time.Millisecond)
	if f.countCalls() != n {
		t.Error("the loop keeps running after cancel")
	}
}
