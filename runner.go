package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/Code-Sphere-Development/HomeSphere/sdk/go/pluginsdk"
)

// sink is what the plugin needs of the SDK client (a fake in the tests).
type sink interface {
	UpsertDevice(pluginsdk.Device) error
	RemoveDevice(extID string) error
	StateWithReason(extCapID string, avail pluginsdk.Availability, reason string, reported any) error
	Logf(level, format string, args ...any)
}

const (
	devicesEvery    = 30 * time.Second
	playlistsEvery  = 5 * time.Minute
	profileEvery    = time.Hour
	defaultSettle   = 600 * time.Millisecond
	errorRetryFloor = 10 * time.Second
)

// capKeys in the order they are shown.
var capKeys = []string{"player", "product"}

// supportedCommands are the commands of the player beyond the basic ones.
var supportedCommands = []string{"shuffle", "repeat", "select_source", "play_media"}

// repeatToSpotify and repeatFromSpotify map the repeat modes of the core
// (off, all, one) to those of Spotify (off, context, track) and back.
var (
	repeatToSpotify   = map[string]string{"off": "off", "all": "context", "one": "track"}
	repeatFromSpotify = map[string]string{"off": "off", "context": "all", "track": "one"}
)

const playlistURIPrefix = "spotify:playlist:"

// runner serves one Spotify account: it polls the playback state, reports
// the device and its capabilities and executes commands.
type runner struct {
	acct   account
	api    *apiClient
	out    sink
	locale string

	settle time.Duration // wait between a command and the refresh
	idle   time.Duration // idle poll interval (0: derived from the playing one)
	poke   chan struct{}

	pollMu sync.Mutex // one poll at a time

	mu          sync.Mutex
	product     string
	profileAt   time.Time
	devs        []connectDevice
	devsAt      time.Time
	lists       []playlist
	listsAt     time.Time
	lastDev     string
	cur         *playerState
	havePlayer  bool
	published   string // signature of the options reported with the device
	status      string // "", ok, reauth_required, unreachable, rate_limited
	sent        map[string]string
	forceLookup bool

	cover coverCache
}

func newRunner(a account, api *apiClient, out sink, locale string) *runner {
	r := &runner{acct: a, api: api, out: out, locale: normalizeLocale(locale), settle: defaultSettle,
		poke: make(chan struct{}, 1), sent: map[string]string{}}
	return r
}

func (r *runner) extID() string         { return "spotify-" + r.acct.ID }
func (r *runner) capID(k string) string { return r.extID() + "-" + k }

func (r *runner) hasCapability(extCapID string) bool {
	for _, k := range capKeys {
		if r.capID(k) == extCapID {
			return true
		}
	}
	return false
}

func (r *runner) keyOf(extCapID string) string {
	for _, k := range capKeys {
		if r.capID(k) == extCapID {
			return k
		}
	}
	return ""
}

// logf redacts the tokens even though nothing logs them on purpose.
func (r *runner) logf(level, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	for _, s := range r.api.secrets() {
		msg = strings.ReplaceAll(msg, s, "[redacted]")
	}
	r.out.Logf(level, "Spotify (%s): %s", r.acct.ID, msg)
}

func (r *runner) wake() {
	select {
	case r.poke <- struct{}{}:
	default:
	}
}

// --- device and capabilities ----------------------------------------------------

// sourcesLocked returns the names of the playback devices (unique, in the
// order Spotify lists them) and the device ID of every name. Devices
// without an ID (restricted ones) cannot be addressed and are left out;
// equal names get a number so that every name resolves to one device.
func (r *runner) sourcesLocked() (names []string, ids map[string]string) {
	ids = map[string]string{}
	for _, d := range r.devs {
		if d.ID == "" {
			continue
		}
		base := strings.TrimSpace(d.Name)
		if base == "" {
			base = pick(r.locale, "Unbenanntes Gerät", "Unnamed device")
		}
		name := base
		for n := 2; ids[name] != ""; n++ {
			name = fmt.Sprintf("%s (%d)", base, n)
		}
		names = append(names, name)
		ids[name] = d.ID
	}
	return names, ids
}

// mediaListLocked is the list of playlists for play_media.
func (r *runner) mediaListLocked() []map[string]any {
	list := make([]map[string]any, 0, len(r.lists))
	for _, p := range r.lists {
		list = append(list, map[string]any{"id": playlistURIPrefix + p.ID, "name": p.Name, "kind": "playlist"})
	}
	return list
}

func (r *runner) device() pluginsdk.Device {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.deviceLocked()
}

func (r *runner) deviceLocked() pluginsdk.Device {
	l := r.locale
	names, _ := r.sourcesLocked()
	if names == nil {
		names = []string{}
	}
	c := func(key, typ string, diag, confirms bool, attrs map[string]any) pluginsdk.Capability {
		return pluginsdk.Capability{ExternalID: r.capID(key), Key: key, Name: capName(l, key), Type: typ,
			Diagnostic: diag, ConfirmsState: confirms, Attributes: attrs}
	}
	prod := r.product
	if prod == "" {
		prod = "unknown"
	}
	return pluginsdk.Device{
		ExternalID: r.extID(), Name: deviceTitle(l, r.acct.title()), Manufacturer: "Spotify", Model: "Spotify Connect",
		Capabilities: []pluginsdk.Capability{
			c("player", pluginsdk.TypeMediaPlayer, false, true, map[string]any{
				"supported_commands": supportedCommands, "source_list": names, "media_list": r.mediaListLocked()}),
			c("product", pluginsdk.TypeSensor, true, false, map[string]any{"value_labels": productLabels(l)}),
		},
	}
}

func optSignature(names []string, ids map[string]string, media []map[string]any, product string) string {
	b, _ := json.Marshal([]any{names, ids, media, product})
	return string(b)
}

// publishDeviceLocked reports the device again if what it offers changed.
func (r *runner) publishDevice(force bool) {
	r.mu.Lock()
	names, ids := r.sourcesLocked()
	sig := optSignature(names, ids, r.mediaListLocked(), r.product)
	if !force && sig == r.published {
		r.mu.Unlock()
		return
	}
	dev := r.deviceLocked()
	r.published = sig
	r.mu.Unlock()
	if err := r.out.UpsertDevice(dev); err != nil {
		r.logf("warn", "reporting the device failed: %v", err)
	}
}

// --- states ------------------------------------------------------------------------

func (r *runner) send(key string, avail pluginsdk.Availability, reason string, reported any) {
	b, _ := json.Marshal(reported)
	sig := string(avail) + "|" + reason + "|" + string(b)
	r.mu.Lock()
	if r.sent[key] == sig {
		r.mu.Unlock()
		return
	}
	r.sent[key] = sig
	r.mu.Unlock()
	_ = r.out.StateWithReason(r.capID(key), avail, reason, reported)
}

type nowPlaying struct {
	kind, title, artist, album string
	images                     []image
	durationMS                 int64
}

func describeItem(ps *playerState) nowPlaying {
	var n nowPlaying
	if ps == nil || ps.Item == nil {
		return n
	}
	it := ps.Item
	n.kind, n.title, n.durationMS = it.Type, it.Name, it.DurationMS
	switch {
	case it.Show != nil: // podcast episode
		n.artist, n.album = it.Show.Publisher, it.Show.Name
		n.images = it.Images
		if len(n.images) == 0 {
			n.images = it.Show.Images
		}
	default:
		names := make([]string, 0, len(it.Artists))
		for _, a := range it.Artists {
			names = append(names, a.Name)
		}
		n.artist = strings.Join(names, ", ")
		if it.Album != nil {
			n.album = it.Album.Name
			n.images = it.Album.Images
		}
	}
	return n
}

func (r *runner) publishStates(ctx context.Context, ps *playerState) {
	np := describeItem(ps)
	player := map[string]any{"on": false, "playing": false, "shuffle": false, "repeat": "off", "source": "",
		"media_title": np.title, "media_artist": np.artist, "media_album": np.album, "position": 0, "duration": np.durationMS / 1000}
	if ps != nil {
		player["on"], player["playing"] = ps.IsPlaying, ps.IsPlaying
		player["position"] = ps.ProgressMS / 1000
		player["shuffle"] = ps.Shuffle
		if m, ok := repeatFromSpotify[ps.Repeat]; ok {
			player["repeat"] = m
		}
		if d := ps.Device; d != nil {
			player["source"] = r.sourceName(d)
			if d.VolumePercent != nil {
				player["volume"] = *d.VolumePercent
			}
		}
		if img := r.coverImage(ctx, np.images); img != "" {
			player["media_image_url"] = img
		}
	}
	r.mu.Lock()
	prod := r.product
	r.mu.Unlock()
	if prod == "" {
		prod = "unknown"
	}
	av := pluginsdk.Available
	r.send("player", av, "", player)
	r.send("product", av, "", map[string]any{"value": prod})
}

// sourceName is the name under which the device is offered in source_list.
func (r *runner) sourceName(d *connectDevice) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	names, ids := r.sourcesLocked()
	for _, n := range names {
		if d.ID != "" && ids[n] == d.ID {
			return n
		}
	}
	return d.Name
}

func (r *runner) markUnavailable(reason string) {
	for _, k := range capKeys {
		r.send(k, pluginsdk.Unavailable, reason, nil)
	}
}

// setStatus logs a change of the connection state once.
func (r *runner) setStatus(s string) {
	r.mu.Lock()
	prev := r.status
	r.status = s
	r.mu.Unlock()
	if prev == s {
		return
	}
	switch s {
	case "ok":
		if prev != "" {
			r.logf("info", "Spotify is reachable again")
		}
	case "reauth_required":
		r.logf("warn", "the sign-in has expired or was revoked: add the account again")
	case "rate_limited":
		r.logf("warn", "Spotify limits the requests; waiting")
	default:
		r.logf("warn", "Spotify cannot be reached")
	}
}

// --- polling -------------------------------------------------------------------------

// poll reads the state and reports it. The first result says whether music
// plays (it sets the pace); an error is the reason the poll failed.
func (r *runner) poll(ctx context.Context) (bool, error) {
	r.pollMu.Lock()
	defer r.pollMu.Unlock()
	now := time.Now()
	r.mu.Lock()
	needProfile := r.product == "" || now.Sub(r.profileAt) > profileEvery
	r.mu.Unlock()
	if needProfile {
		p, err := r.api.me(ctx)
		if err != nil {
			return false, r.failed(err)
		}
		r.mu.Lock()
		r.product, r.profileAt = normalizeProduct(p.Product), now
		r.mu.Unlock()
	}
	ps, err := r.api.player(ctx)
	if err != nil {
		return false, r.failed(err)
	}
	r.mu.Lock()
	r.cur, r.havePlayer = ps, true
	if ps != nil && ps.Device != nil && ps.Device.ID != "" {
		r.lastDev = ps.Device.ID
	}
	needDevs := r.forceLookup || r.devsAt.IsZero() || now.Sub(r.devsAt) > devicesEvery
	needLists := r.listsAt.IsZero() || now.Sub(r.listsAt) > playlistsEvery
	r.forceLookup = false
	r.mu.Unlock()
	if needDevs {
		if d, err := r.api.devices(ctx); err == nil {
			r.mu.Lock()
			r.devs, r.devsAt = d, now
			r.mu.Unlock()
		} else if errCode(err) == "rate_limited" {
			return false, r.failed(err)
		}
	}
	if needLists {
		if l, err := r.api.playlists(ctx); err == nil {
			r.mu.Lock()
			r.lists, r.listsAt = l, now
			r.mu.Unlock()
		} else if errCode(err) == "rate_limited" {
			return false, r.failed(err)
		}
	}
	r.setStatus("ok")
	r.publishDevice(false)
	r.publishStates(ctx, ps)
	return ps != nil && ps.IsPlaying, nil
}

// failed classifies an error of a poll, reports the capabilities as
// unavailable where that is true and returns the error.
func (r *runner) failed(err error) error {
	if errors.Is(err, context.Canceled) {
		return err
	}
	switch errCode(err) {
	case "auth_expired":
		r.setStatus("reauth_required")
		r.markUnavailable(pick(r.locale, "Neue Anmeldung nötig", "Sign-in required"))
	case "rate_limited":
		r.setStatus("rate_limited") // the last states stay
	default:
		r.setStatus("unreachable")
		r.markUnavailable(pluginsdk.ReasonNoResponse)
	}
	return err
}

func (r *runner) interval(playing bool, every time.Duration) time.Duration {
	if playing {
		return every
	}
	if r.idle > 0 {
		return r.idle
	}
	return idleEvery(every)
}

// run polls until ctx is cancelled.
func (r *runner) run(ctx context.Context, every time.Duration) {
	r.publishDevice(true)
	for {
		playing, err := r.poll(ctx)
		wait := r.interval(playing, every)
		if err != nil {
			if d := r.api.blockedFor(); d > 0 {
				wait = d + time.Second
			} else if wait < errorRetryFloor && r.idle == 0 {
				wait = errorRetryFloor
			}
			if code := errCode(err); code == "auth_expired" {
				wait = 5 * time.Minute // the user has to act; checking again is cheap
			}
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-r.poke:
			t.Stop()
		}
	}
}

// --- commands -----------------------------------------------------------------------

func toSDKError(err error) error {
	var ae *apiError
	if !errors.As(err, &ae) {
		return err
	}
	switch ae.Code {
	case "unavailable":
		return pluginsdk.ErrUnavailable
	case "rate_limited":
		return pluginsdk.Errorf("rate_limited", "Spotify limits the requests; try again in %d seconds", int(ae.RetryAfter.Seconds())+1)
	}
	if ae.Msg != "" {
		return pluginsdk.Errorf(ae.Code, "%s", ae.Msg)
	}
	return pluginsdk.Errorf(ae.Code, "%s", ae.Code)
}

func intArg(args map[string]any, name string) (int, bool) {
	switch v := args[name].(type) {
	case float64:
		return int(v + 0.5), !math.IsNaN(v) && !math.IsInf(v, 0)
	case int:
		return v, true
	case json.Number:
		f, err := v.Float64()
		return int(f + 0.5), err == nil
	}
	return 0, false
}

func (r *runner) candidateDevice() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lastDev != "" {
		for _, d := range r.devs {
			if d.ID == r.lastDev {
				return r.lastDev
			}
		}
	}
	if len(r.devs) > 0 {
		return r.devs[0].ID
	}
	return r.lastDev
}

func (r *runner) active() (id string, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cur != nil && r.cur.Device != nil {
		return r.cur.Device.ID, true
	}
	return "", false
}

// playOn starts or resumes playback (of contextURI, if not empty), on the
// active device or else on the last known one.
func (r *runner) playOn(ctx context.Context, contextURI string) error {
	dev := ""
	if _, ok := r.active(); !ok {
		dev = r.candidateDevice()
	}
	err := r.api.play(ctx, dev, contextURI)
	if errCode(err) == "no_active_device" && dev == "" {
		if c := r.candidateDevice(); c != "" {
			return r.api.play(ctx, c, contextURI)
		}
	}
	return err
}

func (r *runner) isPlaying() (playing, known bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cur != nil && r.cur.IsPlaying, r.havePlayer
}

// command executes a command of one of the capabilities; the state is read
// again afterwards.
func (r *runner) command(ctx context.Context, extCapID, name string, args map[string]any) error {
	key := r.keyOf(extCapID)
	if key == "" {
		return pluginsdk.Errorf("invalid_args", "unknown capability %q", extCapID)
	}
	r.mu.Lock()
	free := r.product == "free"
	r.mu.Unlock()
	if free {
		return pluginsdk.Errorf("premium_required", "Spotify only allows playback control with a Premium subscription")
	}
	err := r.execute(ctx, key, name, args)
	if err != nil {
		return toSDKError(err)
	}
	r.mu.Lock()
	r.forceLookup = key == "player" && (name == "select_source" || name == "play_media")
	r.mu.Unlock()
	select {
	case <-time.After(r.settle):
	case <-ctx.Done():
	}
	_, _ = r.poll(ctx)
	return nil
}

func (r *runner) execute(ctx context.Context, key, name string, args map[string]any) error {
	bad := func(format string, a ...any) error {
		return &apiError{Code: "invalid_args", Msg: fmt.Sprintf(format, a...)}
	}
	switch key {
	case "player":
		switch name {
		case "play", "turn_on":
			return r.playOn(ctx, "")
		case "pause", "turn_off":
			if playing, known := r.isPlaying(); known && !playing {
				return nil // Spotify rejects pausing what is paused
			}
			return r.api.pause(ctx)
		case "next":
			return r.api.skip(ctx, true)
		case "previous":
			return r.api.skip(ctx, false)
		case "set_volume":
			v, ok := intArg(args, "value")
			if !ok || v < 0 || v > 100 {
				return bad("volume must be 0 to 100")
			}
			r.mu.Lock()
			unsupported := r.cur != nil && r.cur.Device != nil && r.cur.Device.SupportsVol != nil && !*r.cur.Device.SupportsVol
			r.mu.Unlock()
			if unsupported {
				return &apiError{Code: "volume_unsupported", Msg: "this device cannot change its volume"}
			}
			return r.api.setVolume(ctx, v)
		case "shuffle":
			on, ok := args["shuffle"].(bool)
			if !ok {
				return bad("shuffle must be true or false")
			}
			return r.api.setShuffle(ctx, on)
		case "repeat":
			mode, _ := args["mode"].(string)
			state, ok := repeatToSpotify[mode]
			if !ok {
				return bad("repeat must be off, all or one")
			}
			return r.api.setRepeat(ctx, state)
		case "select_source":
			src, _ := args["source"].(string)
			r.mu.Lock()
			_, ids := r.sourcesLocked()
			r.mu.Unlock()
			id, ok := ids[src]
			if !ok {
				return bad("unknown device")
			}
			playing, _ := r.isPlaying()
			return r.api.transfer(ctx, id, playing)
		case "play_media":
			id, _ := args["id"].(string)
			if kind, _ := args["kind"].(string); kind != "" && kind != "playlist" {
				return bad("only playlists can be played")
			}
			r.mu.Lock()
			known := false
			for _, p := range r.lists {
				known = known || playlistURIPrefix+p.ID == id
			}
			r.mu.Unlock()
			if !known {
				return bad("unknown playlist")
			}
			return r.playOn(ctx, id)
		}
	default:
		return pluginsdk.Errorf("unsupported", "%s has no commands", key)
	}
	return bad("unknown command %q", name)
}

// info is the status shown on the overview page; it holds no secrets.
func (r *runner) info() map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.status
	if st == "" {
		st = "starting"
	}
	prod := r.product
	playing := r.cur != nil && r.cur.IsPlaying
	return map[string]any{"id": r.acct.ID, "name": r.acct.title(), "product": prod, "status": st, "playing": playing,
		"devices": len(r.devs), "playlists": len(r.lists)}
}

// normalizeProduct maps the "product" of the profile to premium, free or
// unknown ("open" is the legacy name of the free tier).
func normalizeProduct(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "premium":
		return "premium"
	case "free", "open":
		return "free"
	}
	return "unknown"
}
