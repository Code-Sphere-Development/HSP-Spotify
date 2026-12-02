package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	// redirectURI is registered in the user's Spotify app. Spotify allows the
	// loopback address; nothing listens there, the user pastes the URL the
	// browser ends on.
	redirectURI  = "http://127.0.0.1:8888/callback"
	redirectHost = "127.0.0.1:8888"
	redirectPath = "/callback"

	scopes = "user-read-playback-state user-modify-playback-state user-read-currently-playing playlist-read-private playlist-read-collaborative"

	sessionTTL   = 15 * time.Minute
	maxSessions  = 8
	maxCodeLen   = 2048
	maxPasteLen  = 4096
	verifierSize = 48 // random bytes -> 64 characters
)

var clientIDRe = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

// pendingAuth is a started login: the PKCE verifier stays in memory only.
type pendingAuth struct {
	verifier string
	clientID string
	expires  time.Time
}

func randomString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// newPKCE returns a code verifier (64 base64url characters) and its S256
// challenge.
func newPKCE() (verifier, challenge string, err error) {
	b := make([]byte, verifierSize)
	if _, err = rand.Read(b); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(b)
	return verifier, pkceChallenge(verifier), nil
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func authorizeURL(authBase, clientID, state, challenge string) string {
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"scope":                 {scopes},
		"redirect_uri":          {redirectURI},
		"state":                 {state},
		"code_challenge_method": {"S256"},
		"code_challenge":        {challenge},
	}
	return authBase + "/authorize?" + q.Encode()
}

// parseCallback reads what the user pasted: the whole URL the browser ended
// on (http://127.0.0.1:8888/callback?code=...&state=...) or just its query.
// It returns an apiError with the code bad_callback for anything else.
func parseCallback(raw string) (code, state, oauthErr string, err error) {
	raw = strings.TrimSpace(raw)
	bad := &apiError{Code: "bad_callback"}
	if raw == "" || len(raw) > maxPasteLen {
		return "", "", "", bad
	}
	var q url.Values
	switch {
	case strings.Contains(raw, "://"):
		u, perr := url.Parse(raw)
		if perr != nil || u.Scheme != "http" || u.Host != redirectHost || u.Path != redirectPath {
			return "", "", "", bad
		}
		q = u.Query()
	default:
		q, err = url.ParseQuery(strings.TrimPrefix(raw, "?"))
		if err != nil {
			return "", "", "", bad
		}
	}
	code, state, oauthErr = q.Get("code"), q.Get("state"), q.Get("error")
	if len(code) > maxCodeLen || len(state) > 128 || len(oauthErr) > 64 {
		return "", "", "", bad
	}
	if state == "" || (oauthErr == "" && code == "") {
		return "", "", "", bad
	}
	return code, state, oauthErr, nil
}

func sameState(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
