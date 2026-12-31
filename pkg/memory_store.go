// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package pkg

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
)

type memObject struct {
	data []byte
	meta ObjectMeta
}

var _ Store = (*MemoryStore)(nil)

// MemoryStore is a concurrency-safe, hermetic in-memory Store for unit tests.
type MemoryStore struct {
	mu      sync.RWMutex
	blobs   map[string]memObject
	meta    map[string]memObject
	pingErr error
}

// NewMemoryStore initializes an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		blobs: make(map[string]memObject),
		meta:  make(map[string]memObject),
	}
}

// SetPingError injects an error returned by Ping (for testing /readyz).
func (m *MemoryStore) SetPingError(err error) {
	m.mu.Lock()
	m.pingErr = err
	m.mu.Unlock()
}

func (m *MemoryStore) Ping(_ context.Context) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.pingErr
}

func (m *MemoryStore) Put(_ context.Context, key string, r io.Reader, _ int64, contentType string) (ObjectMeta, error) {
	if !ValidKey(key) {
		return ObjectMeta{}, ErrInvalidKey
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		return ObjectMeta{}, err
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	om := ObjectMeta{
		Key:         key,
		Size:        int64(len(raw)),
		ContentType: contentType,
		SHA256:      SHA256Hex(raw),
		SHA512:      SHA512Hex(raw),
		UpdatedAt:   time.Now().UTC(),
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)

	m.mu.Lock()
	m.blobs[key] = memObject{data: cp, meta: om}
	m.mu.Unlock()
	return om, nil
}

func (m *MemoryStore) Get(_ context.Context, key string) (io.ReadCloser, ObjectMeta, error) {
	if !ValidKey(key) {
		return nil, ObjectMeta{}, ErrInvalidKey
	}
	m.mu.RLock()
	obj, ok := m.blobs[key]
	m.mu.RUnlock()
	if !ok {
		return nil, ObjectMeta{}, ErrNotFound
	}
	cp := make([]byte, len(obj.data))
	copy(cp, obj.data)
	return io.NopCloser(bytes.NewReader(cp)), obj.meta, nil
}

func (m *MemoryStore) Stat(_ context.Context, key string) (ObjectMeta, error) {
	if !ValidKey(key) {
		return ObjectMeta{}, ErrInvalidKey
	}
	m.mu.RLock()
	obj, ok := m.blobs[key]
	m.mu.RUnlock()
	if !ok {
		return ObjectMeta{}, ErrNotFound
	}
	return obj.meta, nil
}

func (m *MemoryStore) Delete(_ context.Context, key string) error {
	if !ValidKey(key) {
		return ErrInvalidKey
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.blobs[key]; !ok {
		return ErrNotFound
	}
	delete(m.blobs, key)
	return nil
}

func (m *MemoryStore) List(_ context.Context, prefix string) ([]string, error) {
	m.mu.RLock()
	seen := make(map[string]struct{})
	for k := range m.blobs {
		if strings.HasPrefix(k, prefix) {
			seen[k] = struct{}{}
		}
	}
	for k := range m.meta {
		if strings.HasPrefix(k, prefix) {
			seen[k] = struct{}{}
		}
	}
	m.mu.RUnlock()

	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

func (m *MemoryStore) PutMeta(_ context.Context, key string, data []byte, contentType string) error {
	if !ValidKey(key) {
		return ErrInvalidKey
	}
	if len(data) > MaxMetaBytes {
		return errors.New("pkg: metadata exceeds size limit")
	}
	if contentType == "" {
		contentType = "application/json"
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	om := ObjectMeta{
		Key:         key,
		Size:        int64(len(cp)),
		ContentType: contentType,
		SHA256:      SHA256Hex(cp),
		SHA512:      SHA512Hex(cp),
		UpdatedAt:   time.Now().UTC(),
	}
	m.mu.Lock()
	m.meta[key] = memObject{data: cp, meta: om}
	m.mu.Unlock()
	return nil
}

func (m *MemoryStore) GetMeta(_ context.Context, key string) ([]byte, error) {
	if !ValidKey(key) {
		return nil, ErrInvalidKey
	}
	m.mu.RLock()
	obj, ok := m.meta[key]
	m.mu.RUnlock()
	if !ok {
		return nil, ErrNotFound
	}
	cp := make([]byte, len(obj.data))
	copy(cp, obj.data)
	return cp, nil
}

func (m *MemoryStore) DeleteMeta(_ context.Context, key string) error {
	if !ValidKey(key) {
		return ErrInvalidKey
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.meta[key]; !ok {
		return ErrNotFound
	}
	delete(m.meta, key)
	return nil
}
