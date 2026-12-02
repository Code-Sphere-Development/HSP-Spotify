package main

import "strings"

// defaultLocale is used when the core sends no or an unknown language.
const defaultLocale = "de"

// normalizeLocale reduces the system language sent by the core ("de", "en",
// perhaps "de-DE") to a supported one; anything else becomes "de".
func normalizeLocale(locale string) string {
	l := strings.ToLower(strings.TrimSpace(locale))
	if i := strings.IndexAny(l, "-_"); i > 0 {
		l = l[:i]
	}
	if l == "de" || l == "en" {
		return l
	}
	return defaultLocale
}

// pick returns the German or the English text, by locale.
func pick(locale, de, en string) string {
	if normalizeLocale(locale) == "en" {
		return en
	}
	return de
}

// capNames are the capability names by key: {de, en}.
var capNames = map[string][2]string{
	"player":   {"Wiedergabe", "Playback"},
	"shuffle":  {"Zufallswiedergabe", "Shuffle"},
	"repeat":   {"Wiederholen", "Repeat"},
	"device":   {"Wiedergabegerät", "Playback device"},
	"playlist": {"Playlist", "Playlist"},
	"title":    {"Titel", "Title"},
	"artist":   {"Interpret", "Artist"},
	"album":    {"Album", "Album"},
	"progress": {"Position", "Position"},
	"duration": {"Länge", "Length"},
	"cover":    {"Cover-URL", "Cover URL"},
	"product":  {"Abo", "Subscription"},
}

// capName is the name of the capability with the key.
func capName(locale, key string) string {
	n := capNames[key]
	return pick(locale, n[0], n[1])
}

// Texts of option values (value_labels), by raw value.
func repeatLabels(locale string) map[string]string {
	return map[string]string{
		"off":     pick(locale, "Aus", "Off"),
		"context": pick(locale, "Playlist/Album", "Playlist/album"),
		"track":   pick(locale, "Titel", "Track"),
	}
}

func noneLabel(locale string, key string) string {
	if key == "playlist" {
		return pick(locale, "Keine Playlist", "No playlist")
	}
	return pick(locale, "Kein aktives Gerät", "No active device")
}

func productLabels(locale string) map[string]string {
	return map[string]string{"premium": "Premium", "free": pick(locale, "Kostenlos", "Free"), "unknown": pick(locale, "Unbekannt", "Unknown")}
}

func deviceTitle(locale, name string) string {
	return "Spotify – " + name
}
