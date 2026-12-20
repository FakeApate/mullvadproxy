// Copyright © 2026 fakeapate <fakeapate@pm.me>
// SPDX-License-Identifier: MIT

package mullvadproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync/atomic"
	"time"
)

// Relays holds the most recently loaded Mullvad relay list.
// Readers call Relays.Load(); a nil return means no list is loaded yet.
// Writes happen only from update (single-writer, many-reader).
var Relays atomic.Pointer[MullvadRelays]

// httpClient is the shared client used for all outbound Mullvad API calls.
// Timeout covers the full request; per-call cancellation is via context.
var httpClient = &http.Client{Timeout: 30 * time.Second}

// metadata stores the ETag and Last-Modified values from the last successful fetch,
// persisted to disk so freshness checks survive restarts.
type metadata struct {
	ETag         string    `json:"etag"`
	LastModified time.Time `json:"last_modified"`
}

// update refreshes [Relays] from the Mullvad API. On cold start (Relays == nil)
// it loads the on-disk cache first, so a usable list is available even when the
// API is unreachable. It then issues a conditional HEAD and downloads the full
// list only when the remote ETag or Last-Modified indicates newer content, or
// when no list could be loaded from the cache.
func update(ctx context.Context, cfg MullvadConfig) error {
	if Relays.Load() == nil {
		// A missing or corrupt cache leaves Relays nil, which forces the fetch below.
		_ = parse(cfg)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, cfg.RelayURL, nil)
	if err != nil {
		return err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	if err := resp.Body.Close(); err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HEAD %s: status %d", cfg.RelayURL, resp.StatusCode)
	}

	remoteETag := resp.Header.Get("ETag")
	remoteLastModified, _ := time.Parse(time.RFC1123, resp.Header.Get("Last-Modified"))

	meta, err := loadMeta(cfg)
	if err != nil {
		return err
	}

	remoteIsNewer := (remoteETag != "" && remoteETag != meta.ETag) ||
		(!remoteLastModified.IsZero() && remoteLastModified.After(meta.LastModified))

	if !remoteIsNewer && Relays.Load() != nil {
		return nil
	}
	return fetch(ctx, cfg, remoteETag, remoteLastModified)
}

// fetch downloads the relay list, stores it in [Relays], writes it to
// cfg.DataFile, and records the supplied etag and lastModified to cfg.MetaFile
// so the next update call can short-circuit when the remote has not changed.
// An invalid body changes nothing, so the next update retries the download.
func fetch(ctx context.Context, cfg MullvadConfig, etag string, lastModified time.Time) (err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.RelayURL, nil)
	if err != nil {
		return err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("GET %s: status %d", cfg.RelayURL, resp.StatusCode)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	var relays MullvadRelays
	if err := json.Unmarshal(data, &relays); err != nil {
		return fmt.Errorf("decode relay list from %s: %w", cfg.RelayURL, err)
	}
	Relays.Store(&relays)

	if err := os.WriteFile(cfg.DataFile, data, 0644); err != nil {
		return err
	}

	metaData, err := json.Marshal(metadata{ETag: etag, LastModified: lastModified})
	if err != nil {
		return err
	}
	return os.WriteFile(cfg.MetaFile, metaData, 0644)
}

// parse reads cfg.DataFile and populates the package-level [Relays] variable.
// Returns an error if the file is missing or contains invalid JSON; callers
// use that signal to fall back to a network refetch.
func parse(cfg MullvadConfig) error {
	data, err := os.ReadFile(cfg.DataFile)
	if err != nil {
		return err
	}
	var relays MullvadRelays
	if err := json.Unmarshal(data, &relays); err != nil {
		return err
	}
	Relays.Store(&relays)
	return nil
}

// loadMeta returns the persisted freshness metadata from cfg.MetaFile.
// A missing or corrupt file yields a zero metadata and nil error, because the
// only cost is one refetch that rewrites the file. Other read failures are
// returned to the caller.
func loadMeta(cfg MullvadConfig) (metadata, error) {
	data, err := os.ReadFile(cfg.MetaFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return metadata{}, nil
		}
		return metadata{}, err
	}
	var meta metadata
	if err := json.Unmarshal(data, &meta); err != nil {
		return metadata{}, nil
	}
	return meta, nil
}
