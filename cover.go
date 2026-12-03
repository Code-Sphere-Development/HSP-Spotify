package main

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	coverHost     = "i.scdn.co" // the only host cover images are fetched from
	coverMinWidth = 64          // smallest edge worth showing
	coverMaxBytes = 100 << 10   // larger images are not embedded
	coverTimeout  = 8 * time.Second
	coverRetry    = 2 * time.Minute // wait before a failed image is tried again
)

// coverAllowed accepts only https URLs without credentials on the Spotify
// image host.
func coverAllowed(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.User == nil && strings.EqualFold(u.Hostname(), coverHost) && u.Port() == ""
}

// pickCover chooses the smallest allowed image that is at least
// coverMinWidth wide; if there is none, the widest allowed one (an image
// without a width counts as the smallest).
func pickCover(imgs []image, allowed func(string) bool) string {
	best, bestW := "", 0
	small, smallW := "", -1
	for _, im := range imgs {
		if !allowed(im.URL) {
			continue
		}
		if im.Width >= coverMinWidth {
			if best == "" || im.Width < bestW {
				best, bestW = im.URL, im.Width
			}
		} else if im.Width > smallW {
			small, smallW = im.URL, im.Width
		}
	}
	if best != "" {
		return best
	}
	return small
}

// coverCache holds the embedded image of the current track, by source URL,
// so it is fetched once per track. A failure is remembered for a while.
type coverCache struct {
	mu       sync.Mutex
	url      string
	data     string // data URL, "" after a failure
	failedAt time.Time

	allowed func(string) bool // seam for tests (nil: coverAllowed)
}

func (c *coverCache) allow(u string) bool {
	if c.allowed != nil {
		return c.allowed(u)
	}
	return coverAllowed(u)
}

// coverImage returns the cover as a data URL, or "" if there is none or it
// cannot be fetched.
func (r *runner) coverImage(ctx context.Context, imgs []image) string {
	c := &r.cover
	src := pickCover(imgs, c.allow)
	if src == "" {
		return ""
	}
	c.mu.Lock()
	if c.url == src && (c.data != "" || time.Since(c.failedAt) < coverRetry) {
		d := c.data
		c.mu.Unlock()
		return d
	}
	c.mu.Unlock()
	data, err := r.fetchCover(ctx, src)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.url, c.data = src, data
	if err != nil {
		c.failedAt = time.Now()
		return ""
	}
	return data
}

type coverError string

func (e coverError) Error() string { return string(e) }

// fetchCover loads one image without credentials, with a deadline, a size
// cap and a content type check, and returns it as a data URL.
func (r *runner) fetchCover(ctx context.Context, src string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, coverTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "image/jpeg, image/png, image/webp")
	resp, err := r.api.hc.Do(req) // never follows redirects
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", coverError("status")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, coverMaxBytes+1))
	if err != nil {
		return "", err
	}
	if len(body) > coverMaxBytes || len(body) == 0 {
		return "", coverError("size")
	}
	typ := http.DetectContentType(body)
	hdr := strings.ToLower(strings.TrimSpace(strings.SplitN(resp.Header.Get("Content-Type"), ";", 2)[0]))
	switch typ {
	case "image/jpeg", "image/png", "image/webp":
	default:
		return "", coverError("type")
	}
	if hdr != typ {
		return "", coverError("type")
	}
	return "data:" + typ + ";base64," + base64.StdEncoding.EncodeToString(body), nil
}
