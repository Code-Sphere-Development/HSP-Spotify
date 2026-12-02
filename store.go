package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const accountsFile = "accounts.json"

var userIDRe = regexp.MustCompile(`^[A-Za-z0-9._~+@%-]{1,128}$`)

// account is a Spotify account added through "Gerät hinzufügen". The refresh
// token is stored here (plugin data directory, mode 0600) and nowhere else;
// it is never part of an action result, a log line, a state or an error.
type account struct {
	ID       string `json:"id"` // Spotify user ID
	Name     string `json:"name"`
	ClientID string `json:"client_id"`
	Refresh  string `json:"refresh_token"`
}

func (a account) valid() error {
	switch {
	case !userIDRe.MatchString(a.ID):
		return errors.New("user id is not valid")
	case !clientIDRe.MatchString(a.ClientID):
		return errors.New("client id is not valid")
	case a.Refresh == "" || len(a.Refresh) > 1024:
		return errors.New("refresh token is missing")
	case len(a.Name) > 128:
		return errors.New("name is too long")
	}
	return nil
}

func (a account) title() string {
	if strings.TrimSpace(a.Name) != "" {
		return a.Name
	}
	return a.ID
}

// store keeps the accounts in dir; an empty dir means no storage.
type store struct{ dir string }

type storeFile struct {
	Version  int       `json:"version"`
	Accounts []account `json:"accounts"`
}

// load reads the accounts sorted by ID; a missing file is an empty list.
// Errors never contain file contents (they hold tokens).
func (s store) load() ([]account, error) {
	if s.dir == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, accountsFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f storeFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON", accountsFile)
	}
	var out []account
	for _, a := range f.Accounts {
		if err := a.valid(); err != nil {
			return nil, fmt.Errorf("%s: an entry is invalid (%v)", accountsFile, err)
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// save writes the list atomically with mode 0600.
func (s store) save(list []account) error {
	if s.dir == "" {
		return errors.New("the plugin has no data directory")
	}
	raw, err := json.Marshal(storeFile{Version: 1, Accounts: list})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, accountsFile+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after the rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(s.dir, accountsFile))
}
