package main

import (
	"context"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Code-Sphere-Development/HomeSphere/sdk/go/pluginsdk"
)

const loginTimeout = 30 * time.Second

// Action serves the admin actions of plugin.yaml. No result contains a
// token, an authorization code or the verifier.
func (h *handler) Action(ctx context.Context, action string, payload json.RawMessage) (json.RawMessage, error) {
	switch action {
	case "status":
		return json.Marshal(map[string]any{"accounts": len(h.runners())})
	case "refresh":
		rs := h.runners()
		if len(rs) == 0 {
			return nil, pluginsdk.Errorf("not_configured", "no account is connected")
		}
		for _, r := range rs {
			r.wake()
		}
		return json.RawMessage(`{}`), nil
	case "list":
		return json.Marshal(h.list())
	case "remove":
		return h.actionRemove(payload)
	case "begin":
		return h.actionBegin(payload)
	case "finish":
		return h.actionFinish(ctx, payload)
	}
	return nil, pluginsdk.Errorf("unknown_action", "unknown action %q", action)
}

func (h *handler) list() map[string]any {
	h.mu.Lock()
	accts := append([]account(nil), h.accounts...)
	slots := map[string]*runner{}
	for k, s := range h.slots {
		slots[k] = s.r
	}
	h.mu.Unlock()
	items := make([]map[string]any, 0, len(accts))
	clientID := ""
	for _, a := range accts {
		if clientID == "" {
			clientID = a.ClientID
		}
		it := map[string]any{"id": a.ID, "name": a.title(), "product": "", "status": "starting", "playing": false}
		if r := slots[a.ID]; r != nil {
			it = r.info()
		}
		items = append(items, it)
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := strings.ToLower(items[i]["name"].(string)), strings.ToLower(items[j]["name"].(string))
		if a != b {
			return a < b
		}
		return items[i]["id"].(string) < items[j]["id"].(string)
	})
	return map[string]any{"accounts": items, "client_id": clientID, "redirect_uri": redirectURI}
}

func (h *handler) actionRemove(payload json.RawMessage) (json.RawMessage, error) {
	var in struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(payload, &in); err != nil || in.ID == "" {
		return nil, pluginsdk.Errorf("invalid_args", "id is required")
	}
	h.mu.Lock()
	idx := -1
	for i, a := range h.accounts {
		if a.ID == in.ID {
			idx = i
		}
	}
	if idx < 0 {
		h.mu.Unlock()
		return nil, pluginsdk.Errorf("not_found", "no such account")
	}
	next := append(append([]account(nil), h.accounts[:idx]...), h.accounts[idx+1:]...)
	if err := (store{h.dataDir}).save(next); err != nil {
		h.mu.Unlock()
		return nil, pluginsdk.Errorf("store_failed", "saving the accounts failed")
	}
	name := h.accounts[idx].title()
	h.accounts = next
	if s := h.slots[in.ID]; s != nil {
		s.stop()
		delete(h.slots, in.ID)
	}
	out := h.out
	h.mu.Unlock()
	if err := out.RemoveDevice("spotify-" + in.ID); err != nil {
		out.Logf("warn", "Spotify plugin: removing the device failed: %v", err)
	}
	return json.Marshal(map[string]any{"id": in.ID, "name": name})
}

// actionBegin starts a login: it returns the URL the user opens in a
// browser. The PKCE verifier stays in memory.
func (h *handler) actionBegin(payload json.RawMessage) (json.RawMessage, error) {
	var in struct {
		ClientID string `json:"client_id"`
	}
	if len(payload) > 0 {
		if err := json.Unmarshal(payload, &in); err != nil {
			return nil, pluginsdk.Errorf("invalid_args", "payload is not valid")
		}
	}
	cid := strings.ToLower(strings.TrimSpace(in.ClientID))
	if !clientIDRe.MatchString(cid) {
		return nil, pluginsdk.Errorf("invalid_client_id", "the client ID has 32 hexadecimal characters")
	}
	verifier, challenge, err := newPKCE()
	if err != nil {
		return nil, pluginsdk.Errorf("internal", "no random numbers available")
	}
	state, err := randomString(16)
	if err != nil {
		return nil, pluginsdk.Errorf("internal", "no random numbers available")
	}
	h.mu.Lock()
	now := h.now()
	for k, p := range h.pending {
		if now.After(p.expires) {
			delete(h.pending, k)
		}
	}
	for len(h.pending) >= maxSessions {
		oldest := ""
		for k, p := range h.pending {
			if oldest == "" || p.expires.Before(h.pending[oldest].expires) {
				oldest = k
			}
		}
		delete(h.pending, oldest)
	}
	h.pending[state] = &pendingAuth{verifier: verifier, clientID: cid, expires: now.Add(sessionTTL)}
	authBase := h.authBase
	h.mu.Unlock()
	return json.Marshal(map[string]any{"session": state, "authorize_url": authorizeURL(authBase, cid, state, challenge),
		"redirect_uri": redirectURI})
}

// actionFinish takes the URL the user pasted, exchanges the code for tokens,
// stores the refresh token and starts the account.
func (h *handler) actionFinish(ctx context.Context, payload json.RawMessage) (json.RawMessage, error) {
	var in struct {
		Session     string `json:"session"`
		RedirectURL string `json:"redirect_url"`
	}
	if err := json.Unmarshal(payload, &in); err != nil {
		return nil, pluginsdk.Errorf("invalid_args", "payload is not valid")
	}
	h.mu.Lock()
	p := h.pending[in.Session]
	if p != nil && h.now().After(p.expires) {
		delete(h.pending, in.Session)
		p = nil
	}
	h.mu.Unlock()
	if p == nil {
		return nil, pluginsdk.Errorf("no_session", "the sign-in has expired; start it again")
	}
	code, state, oauthErr, err := parseCallback(in.RedirectURL)
	if err != nil {
		return nil, pluginsdk.Errorf("bad_callback", "that is not the address Spotify redirected to")
	}
	if !sameState(state, in.Session) { // the state is required in every case, also with an error answer
		return nil, pluginsdk.Errorf("state_mismatch", "the address belongs to a different sign-in")
	}
	h.mu.Lock()
	delete(h.pending, in.Session) // the code is single-use: from here on a new sign-in is needed
	hc, apiBase, authBase := h.hc, h.apiBase, h.authBase
	h.mu.Unlock()
	if oauthErr != "" {
		if oauthErr == "access_denied" {
			return nil, pluginsdk.Errorf("access_denied", "access was denied in Spotify")
		}
		return nil, pluginsdk.Errorf("auth_failed", "Spotify refused the sign-in")
	}
	cctx, cancel := context.WithTimeout(ctx, loginTimeout)
	defer cancel()
	tr, err := postToken(cctx, hc, authBase, url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {redirectURI}, "client_id": {p.clientID}, "code_verifier": {p.verifier}})
	if err != nil {
		return nil, toSDKError(err)
	}
	if tr.RefreshToken == "" {
		return nil, pluginsdk.Errorf("auth_failed", "Spotify sent no refresh token")
	}
	if tr.Scope != "" {
		granted := " " + tr.Scope + " "
		for _, s := range strings.Fields(scopes) {
			if !strings.Contains(granted, " "+s+" ") {
				return nil, pluginsdk.Errorf("scope_missing", "a permission is missing: %s", s)
			}
		}
	}
	// The profile is read with the new access token through a throwaway client.
	api := newAPIClient(hc, apiBase, authBase, p.clientID, tr.RefreshToken)
	api.access, api.expires = tr.AccessToken, api.now().Add(time.Duration(tr.ExpiresIn)*time.Second)
	me, err := api.me(cctx)
	if err != nil {
		return nil, toSDKError(err)
	}
	if !userIDRe.MatchString(me.ID) {
		return nil, pluginsdk.Errorf("auth_failed", "the Spotify user ID is not usable")
	}
	acct := account{ID: me.ID, Name: strings.TrimSpace(me.DisplayName), ClientID: p.clientID, Refresh: api.refreshToken()}
	if acct.Name == "" {
		acct.Name = me.ID
	}
	if len(acct.Name) > 128 {
		acct.Name = acct.Name[:128]
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	next := append([]account(nil), h.accounts...)
	replaced := false
	for i := range next {
		if next[i].ID == acct.ID {
			next[i], replaced = acct, true
		}
	}
	if !replaced {
		next = append(next, acct)
		sort.Slice(next, func(i, j int) bool { return next[i].ID < next[j].ID })
	}
	if err := (store{h.dataDir}).save(next); err != nil {
		return nil, pluginsdk.Errorf("store_failed", "saving the account failed")
	}
	h.accounts = next
	if s := h.slots[acct.ID]; s != nil {
		s.stop()
	}
	h.startLocked(acct)
	return json.Marshal(map[string]any{"id": acct.ID, "name": acct.title(), "product": normalizeProduct(me.Product), "replaced": replaced})
}
