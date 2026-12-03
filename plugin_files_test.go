package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The core validates the manifest itself (make check runs market pack).
// These tests check what market pack does not: the declared values, the
// configuration schema, the texts and the rules of the sandboxed page.

const pagePath = "plugin/ui/spotify-page.js"

func readTexts(t *testing.T) map[string]map[string]string {
	t.Helper()
	texts := map[string]map[string]string{}
	for _, lang := range []string{"de", "en"} {
		b, err := os.ReadFile(filepath.Join("plugin", "i18n", lang+".json"))
		if err != nil {
			t.Fatal(err)
		}
		tx := map[string]string{}
		if err := json.Unmarshal(b, &tx); err != nil {
			t.Fatal(err)
		}
		texts[lang] = tx
	}
	return texts
}

func readPage(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.FromSlash(pagePath))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestManifest(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("plugin", "plugin.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line, _, _ = strings.Cut(line, "#")
		k, v, ok := strings.Cut(line, ":")
		if ok && !strings.HasPrefix(k, " ") {
			got[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	want := map[string]string{"id": "spotify", "name": "{de: Spotify, en: Spotify}", "version": "0.2.0", "protocol": "1",
		"executable": "plugin-spotify", "config_schema": "schema.json", "translations": "i18n"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	for _, k := range []string{"builtin", "needs", "provides"} {
		if _, ok := got[k]; ok {
			t.Errorf("unexpected %s in the manifest", k)
		}
	}
	m := string(raw)
	for _, want := range []string{"id: spotify", "element: spotify-page", "id: add", "element: spotify-add-page",
		"script: ui/spotify-page.js", "add_device:", "page: add", "mdi:spotify",
		"title: {de: Spotify-Konto hinzufügen, en: Add a Spotify account}"} {
		if !strings.Contains(m, want) {
			t.Errorf("manifest lacks %q", want)
		}
	}
	if n := strings.Count(m, "min: admin"); n != 8 { // 2 pages + 6 actions
		t.Errorf("%d admin-only entries, want 8", n)
	}
	for _, bad := range []string{"min: control", "min: view"} {
		if strings.Contains(m, bad) {
			t.Errorf("manifest has %q", bad)
		}
	}
	for _, a := range []string{"status", "refresh", "list", "remove", "begin", "finish"} {
		if !strings.Contains(m, "{id: "+a+", min: admin}") {
			t.Errorf("action %s missing or not admin-only", a)
		}
	}
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(got["version"]) {
		t.Errorf("version %q", got["version"])
	}
	// Every action of the manifest is served by the handler.
	for _, a := range regexp.MustCompile(`\{id: (\w+), min: admin\}`).FindAllStringSubmatch(m, -1) {
		g := newRig(t)
		if _, err := g.h.Action(g.ctx, a[1], nil); codeOf(err) == "unknown_action" {
			t.Errorf("action %s is not implemented", a[1])
		}
	}
}

func TestSchema(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("plugin", "schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Type       string   `json:"type"`
		Required   []string `json:"required"`
		Properties map[string]struct {
			Type    string `json:"type"`
			Title   string `json:"title"`
			Default any    `json:"default"`
			Min     *int   `json:"minimum"`
			Max     *int   `json:"maximum"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	if s.Type != "object" || len(s.Required) != 0 || len(s.Properties) != 1 {
		t.Errorf("schema = %+v", s)
	}
	p := s.Properties["poll_seconds"]
	if p.Type != "integer" || p.Min == nil || *p.Min != minPollSeconds || p.Max == nil || *p.Max != maxPollSeconds || p.Default != float64(defaultPollSeconds) {
		t.Errorf("poll_seconds = %+v", p)
	}
	for _, lang := range []string{"de", "en"} {
		tx := readTexts(t)[lang]
		for name, pr := range s.Properties {
			if pr.Title == "" || tx[pr.Title] == "" {
				t.Errorf("%s: no %s text for %q", name, lang, pr.Title)
			}
		}
	}
	// No secret field: the refresh token lives in the data directory.
	if strings.Contains(string(raw), "password") {
		t.Error("the schema has a secret field")
	}
}

func TestTextsComplete(t *testing.T) {
	texts := readTexts(t)
	for k, v := range texts["de"] {
		if v == "" || texts["en"][k] == "" {
			t.Errorf("key %s: de %q, en %q", k, v, texts["en"][k])
		}
	}
	for k := range texts["en"] {
		if texts["de"][k] == "" {
			t.Errorf("key %s missing in de", k)
		}
	}
	// Placeholders match in both languages.
	ph := regexp.MustCompile(`\{\w+\}`)
	for k, de := range texts["de"] {
		a, b := ph.FindAllString(de, -1), ph.FindAllString(texts["en"][k], -1)
		if strings.Join(a, ",") != strings.Join(b, ",") {
			t.Errorf("%s: placeholders %v vs %v", k, a, b)
		}
	}
}

// Every error code the plugin can answer has a text.
func TestErrorCodesHaveTexts(t *testing.T) {
	codes := []string{"invalid_client_id", "no_session", "bad_callback", "state_mismatch", "access_denied", "invalid_code",
		"invalid_client", "scope_missing", "auth_failed", "auth_expired", "rate_limited", "unavailable", "forbidden",
		"store_failed", "not_found", "not_configured", "invalid_args", "premium_required"}
	for lang, tx := range readTexts(t) {
		for _, c := range codes {
			if tx["spotify.err."+c] == "" {
				t.Errorf("%s: no text for error %s", lang, c)
			}
		}
	}
	// Every code the Go code produces is on the list.
	listed := map[string]bool{}
	for _, c := range codes {
		listed[c] = true
	}
	// codes only seen in commands (not shown on the pages) are fine.
	cmdOnly := map[string]bool{"internal": true, "unknown_action": true, "unsupported": true, "failed": true, "no_active_device": true, "volume_unsupported": true}
	for _, f := range []string{"actions.go", "api.go", "runner.go", "auth.go"} {
		b, _ := os.ReadFile(f)
		for _, m := range regexp.MustCompile(`(?:Errorf|apiError\{Code:) ?\(?"([a-z_]+)"`).FindAllStringSubmatch(string(b), -1) {
			if !listed[m[1]] && !cmdOnly[m[1]] {
				t.Errorf("%s: error code %q has no page text", f, m[1])
			}
		}
	}
}

var pageKey = regexp.MustCompile(`'(spotify\.(?:ui|add|val|err)\.[a-z0-9_.]+)'`)

// Every text key the page uses exists in both languages, and no stale keys remain.
func TestPageTextKeysBothWays(t *testing.T) {
	js := readPage(t)
	used := map[string]bool{}
	for _, m := range pageKey.FindAllStringSubmatch(js, -1) {
		used[m[1]] = true
	}
	if len(used) < 30 {
		t.Fatalf("found only %d keys", len(used))
	}
	dynamicPrefix := []string{"spotify.err.", "spotify.config.", "spotify.ui.product.", "spotify.ui.status."}
	for lang, tx := range readTexts(t) {
		for k := range used {
			if tx[k] == "" {
				t.Errorf("%s: no text for %s", lang, k)
			}
		}
		for k := range tx {
			dyn := false
			for _, p := range dynamicPrefix {
				dyn = dyn || strings.HasPrefix(k, p)
			}
			if !used[k] && !dyn {
				t.Errorf("%s: key %s is not used by the page", lang, k)
			}
		}
		for _, p := range PRODUCTSFromPage(js) {
			if tx["spotify.ui.product."+p] == "" {
				t.Errorf("%s: product %s has no text", lang, p)
			}
		}
		for _, s := range append(PRODUCTSFromPage(js, "STATUSES"), "playing") {
			if tx["spotify.ui.status."+s] == "" {
				t.Errorf("%s: status %s has no text", lang, s)
			}
		}
	}
}

// PRODUCTSFromPage reads the list constant of the page (PRODUCTS or STATUSES).
func PRODUCTSFromPage(js string, name ...string) []string {
	n := "PRODUCTS"
	if len(name) > 0 {
		n = name[0]
	}
	m := regexp.MustCompile(`const ` + n + ` = \[([^\]]*)\]`).FindStringSubmatch(js)
	if m == nil {
		return nil
	}
	var out []string
	for _, s := range regexp.MustCompile(`'(\w+)'`).FindAllStringSubmatch(m[1], -1) {
		out = append(out, s[1])
	}
	return out
}

// The page runs in a sandboxed iframe (allow-scripts only, opaque origin):
// no form submit, no window.top, no fetch except the guarded text fallback.
func TestPageWorksInSandbox(t *testing.T) {
	js := readPage(t)
	for _, bad := range []string{"createElement('form'", "el('form'", "addEventListener('submit'", "window.top", "window.parent", "parent.",
		"XMLHttpRequest", "localStorage", "document.cookie", "window.open", "innerHTML", "eval("} {
		if strings.Contains(js, bad) {
			t.Errorf("page uses %q, which does not work in the sandbox or is unsafe", bad)
		}
	}
	if n := strings.Count(js, "fetch("); n != 1 || !strings.Contains(js, "window.origin === 'null'") {
		t.Errorf("%d fetch calls, the only one must be the text fallback guarded against the sandbox", n)
	}
	if !strings.Contains(js, "window.smarthome.t") || strings.Index(js, "window.smarthome.t") > strings.Index(js, "texts[key]") {
		t.Error("window.smarthome.t must be asked before the fallback texts")
	}
	if !strings.Contains(js, "type: 'button'") || !strings.Contains(js, "ev.key === 'Enter'") {
		t.Error("buttons must be type=button and Enter handled by hand")
	}
	if strings.Contains(js, "type: 'submit'") {
		t.Error("a submit button")
	}
	manifest, _ := os.ReadFile(filepath.Join("plugin", "plugin.yaml"))
	for _, c := range regexp.MustCompile(`call\('(\w+)'`).FindAllStringSubmatch(js, -1) {
		if !strings.Contains(string(manifest), "{id: "+c[1]+", min: admin}") {
			t.Errorf("page calls action %q, which the manifest does not declare", c[1])
		}
	}
	// The sign-in address is opened with openExternal (a link with target=_blank does not work in the
	// sandbox), guarded for cores without it, and stays visible as read-only text.
	for _, want := range []string{"window.smarthome.openExternal(", "typeof window.smarthome.openExternal === 'function'",
		"gesture_required", "rate_limited", "readOnly: true"} {
		if !strings.Contains(js, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	for _, bad := range []string{"target: '_blank'", "target=\"_blank\"", "el('a'", "href:"} {
		if strings.Contains(js, bad) {
			t.Errorf("page uses %q", bad)
		}
	}
	// The page never shows or sends the pasted address anywhere but to the plugin.
	if strings.Contains(js, "console.") {
		t.Error("the page logs")
	}
}
