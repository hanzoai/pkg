// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package pkg

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	kv "github.com/hanzokv/go/v9"
	hs3 "github.com/hanzos3/go"
	"github.com/hanzos3/go/pkg/credentials"
)

const (
	defaultS3Bucket   = "hanzo-pkg"
	defaultS3Endpoint = "https://s3-http.zt:9005"
	defaultS3Region   = "us-east-1"
	defaultS3Prefix   = "pkg/"
	multipartPartSize = 64 << 20 // 64 MiB
	kvMetaCacheTTL    = 5 * time.Minute
)

// S3Option configures S3Store.
type S3Option func(*S3Store)

// WithRegion sets the S3 region used when auto-creating the backing bucket.
func WithRegion(region string) S3Option {
	return func(s *S3Store) { s.region = region }
}

// WithPrefix sets the S3 key prefix (default "pkg/").
func WithPrefix(prefix string) S3Option {
	return func(s *S3Store) {
		p := strings.Trim(strings.TrimSpace(prefix), "/")
		if p != "" {
			s.prefix = p + "/"
		} else {
			s.prefix = ""
		}
	}
}

// WithKV attaches an optional Pure-PQ ZAP KV client (hanzod :9182 opcode 302)
// for read-through metadata caching and deep /readyz probes.
func WithKV(client *kv.Client) S3Option {
	return func(s *S3Store) { s.kv = client }
}

var _ Store = (*S3Store)(nil)

// S3Store is the stateless production Store backed by Hanzo S3
// (github.com/hanzos3/go, zero PVC) with optional hanzod :9182 Pure-PQ ZAP KV
// (github.com/hanzokv/go/v9) metadata caching.
type S3Store struct {
	client *hs3.Client
	kv     *kv.Client
	bucket string
	region string
	prefix string

	bucketMu    sync.Mutex
	bucketReady bool
}

// NewS3Store constructs an S3-backed Store from an existing hanzos3 client.
func NewS3Store(client *hs3.Client, bucket string, opts ...S3Option) (*S3Store, error) {
	if client == nil {
		return nil, errors.New("pkg: nil S3 client")
	}
	if strings.TrimSpace(bucket) == "" {
		bucket = defaultS3Bucket
	}
	s := &S3Store{
		client: client,
		bucket: bucket,
		region: defaultS3Region,
		prefix: defaultS3Prefix,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s, nil
}

// NewS3StoreFromEnv builds a production S3Store from standard Hanzo S3
// environment variables (PKG_S3_ENDPOINT / S3_ADMIN_ENDPOINT / S3_ENDPOINT,
// PKG_S3_ACCESS_KEY / S3_ADMIN_ACCESS_KEY / S3_ACCESS_KEY,
// PKG_S3_SECRET_KEY / S3_ADMIN_SECRET_KEY / S3_SECRET_KEY,
// PKG_S3_REGION / S3_REGION, PKG_S3_BUCKET / S3_BUCKET) and optional KV_URL
// (zap+pq://127.0.0.1:9182/3).
//
// Plaintext http:// S3 endpoints and S3_SECURE=false are rejected fail-closed;
// all S3 network traffic uses a pooled Pure-PQ mTLS 1.3 transport
// (ML-KEM-1024 + full-chain ML-DSA-65/87 + TLS 1.3 ClientSessionCache).
func NewS3StoreFromEnv(extra ...S3Option) (*S3Store, error) {
	ak := envFirst("PKG_S3_ACCESS_KEY", "S3_ADMIN_ACCESS_KEY", "S3_ACCESS_KEY")
	sk := envFirst("PKG_S3_SECRET_KEY", "S3_ADMIN_SECRET_KEY", "S3_SECRET_KEY")
	if ak == "" || sk == "" {
		return nil, errors.New("pkg: S3 access/secret key required (PKG_S3_ACCESS_KEY/PKG_S3_SECRET_KEY or S3_ACCESS_KEY/S3_SECRET_KEY)")
	}
	ep := envFirst("PKG_S3_ENDPOINT", "S3_ADMIN_ENDPOINT", "S3_ENDPOINT")
	if ep == "" {
		ep = defaultS3Endpoint
	}
	if !envBool("S3_SECURE", true) {
		return nil, fmt.Errorf("%w: S3_SECURE=false is forbidden", ErrPurePQRequired)
	}
	lower := strings.ToLower(ep)
	switch {
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "tcp://"), strings.HasPrefix(lower, "zap://"):
		return nil, fmt.Errorf("%w: plaintext S3 endpoint %q is forbidden", ErrPurePQRequired, ep)
	case strings.HasPrefix(lower, "https://"):
		ep = ep[len("https://"):]
	case strings.HasPrefix(lower, "zap+pq://"):
		ep = ep[len("zap+pq://"):]
	case strings.HasPrefix(lower, "zap+purepq://"):
		ep = ep[len("zap+purepq://"):]
	case strings.Contains(lower, "://"):
		return nil, fmt.Errorf("%w: unsupported S3 endpoint scheme in %q", ErrPurePQRequired, ep)
	}
	ep = strings.TrimRight(ep, "/")
	if ep == "" {
		return nil, fmt.Errorf("%w: empty S3 endpoint host", ErrPurePQRequired)
	}
	region := envFirst("PKG_S3_REGION", "S3_REGION")
	if region == "" {
		region = defaultS3Region
	}
	bucket := envFirst("PKG_S3_BUCKET", "S3_BUCKET")
	if bucket == "" {
		bucket = defaultS3Bucket
	}

	s3ServerName := envFirst("PKG_S3_TLS_SERVER_NAME", "S3_TLS_SERVER_NAME")
	pqTLS, err := LoadPurePQClientTLSConfig(ResolveZAPTLSDir(""), s3ServerName)
	if err != nil {
		return nil, fmt.Errorf("pkg: init Pure-PQ S3 TLS: %w", err)
	}
	pqTransport, err := NewPurePQHTTPTransport(pqTLS)
	if err != nil {
		return nil, fmt.Errorf("pkg: init Pure-PQ S3 transport: %w", err)
	}

	cli, err := hs3.New(ep, &hs3.Options{
		Creds:        credentials.NewStaticV4(ak, sk, ""),
		Secure:       true,
		Transport:    pqTransport,
		Region:       region,
		BucketLookup: hs3.BucketLookupPath,
	})
	if err != nil {
		return nil, fmt.Errorf("pkg: init s3 client: %w", err)
	}

	opts := []S3Option{WithRegion(region)}
	if kvURL := envFirst("PKG_KV_URL", "KV_URL"); kvURL != "" {
		if err := ValidatePurePQKVURL(kvURL); err != nil {
			return nil, fmt.Errorf("pkg: validate KV_URL: %w", err)
		}
		kvOpt, err := kv.ParseURL(kvURL)
		if err != nil {
			return nil, fmt.Errorf("pkg: parse KV_URL: %w", err)
		}
		opts = append(opts, WithKV(kv.NewClient(kvOpt)))
	}
	opts = append(opts, extra...)
	return NewS3Store(cli, bucket, opts...)
}

// Close closes the optional Pure-PQ ZAP KV client.
func (s *S3Store) Close() error {
	if s.kv != nil {
		return s.kv.Close()
	}
	return nil
}

// Ping verifies live S3 reachability (and live hanzod :9182 Pure-PQ ZAP KV
// connectivity when KV_URL is configured).
func (s *S3Store) Ping(ctx context.Context) error {
	if _, err := s.client.BucketExists(ctx, s.bucket); err != nil {
		return fmt.Errorf("pkg: s3 ping failed: %w", err)
	}
	if s.kv != nil {
		if err := s.kv.Ping(ctx).Err(); err != nil {
			return fmt.Errorf("pkg: kv ping failed: %w", err)
		}
	}
	return nil
}

func (s *S3Store) s3Key(key string) string {
	return s.prefix + key
}

func kvMetaKey(key string) string {
	return "pkg:meta:" + key
}

func (s *S3Store) ensureBucket(ctx context.Context) error {
	s.bucketMu.Lock()
	if s.bucketReady {
		s.bucketMu.Unlock()
		return nil
	}
	s.bucketMu.Unlock()

	exists, err := s.client.BucketExists(ctx, s.bucket)
	if err != nil {
		return fmt.Errorf("pkg: check bucket %s: %w", s.bucket, err)
	}
	if !exists {
		if err := s.client.MakeBucket(ctx, s.bucket, hs3.MakeBucketOptions{Region: s.region}); err != nil {
			if ctx.Err() == nil {
				if ok, e2 := s.client.BucketExists(ctx, s.bucket); e2 == nil && ok {
					exists = true
				}
			}
			if !exists {
				return fmt.Errorf("pkg: make bucket %s: %w", s.bucket, err)
			}
		}
	}
	s.bucketMu.Lock()
	s.bucketReady = true
	s.bucketMu.Unlock()
	return nil
}

func isS3NotFound(err error) bool {
	if err == nil {
		return false
	}
	resp := hs3.ToErrorResponse(err)
	return resp.StatusCode == http.StatusNotFound ||
		resp.Code == "NoSuchKey" ||
		resp.Code == "NoSuchBucket" ||
		resp.Code == "NotFound"
}

func (s *S3Store) Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) (ObjectMeta, error) {
	if !ValidKey(key) {
		return ObjectMeta{}, ErrInvalidKey
	}
	if err := s.ensureBucket(ctx); err != nil {
		return ObjectMeta{}, err
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	h256 := sha256.New()
	h512 := sha512.New()
	tee := io.TeeReader(r, io.MultiWriter(h256, h512))
	info, err := s.client.PutObject(ctx, s.bucket, s.s3Key(key), tee, size, hs3.PutObjectOptions{
		ContentType: contentType,
		PartSize:    multipartPartSize,
	})
	if err != nil {
		return ObjectMeta{}, err
	}
	return ObjectMeta{
		Key:         key,
		Size:        info.Size,
		ContentType: contentType,
		SHA256:      hex.EncodeToString(h256.Sum(nil)),
		SHA512:      hex.EncodeToString(h512.Sum(nil)),
		UpdatedAt:   time.Now().UTC(),
	}, nil
}

func (s *S3Store) Get(ctx context.Context, key string) (io.ReadCloser, ObjectMeta, error) {
	if !ValidKey(key) {
		return nil, ObjectMeta{}, ErrInvalidKey
	}
	if err := s.ensureBucket(ctx); err != nil {
		return nil, ObjectMeta{}, err
	}
	rc, info, _, err := (hs3.Core{Client: s.client}).GetObject(ctx, s.bucket, s.s3Key(key), hs3.GetObjectOptions{})
	if err != nil {
		if isS3NotFound(err) {
			return nil, ObjectMeta{}, ErrNotFound
		}
		return nil, ObjectMeta{}, err
	}
	ct := info.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	return rc, ObjectMeta{
		Key:         key,
		Size:        info.Size,
		ContentType: ct,
		UpdatedAt:   info.LastModified,
	}, nil
}

func (s *S3Store) Stat(ctx context.Context, key string) (ObjectMeta, error) {
	if !ValidKey(key) {
		return ObjectMeta{}, ErrInvalidKey
	}
	if err := s.ensureBucket(ctx); err != nil {
		return ObjectMeta{}, err
	}
	info, err := s.client.StatObject(ctx, s.bucket, s.s3Key(key), hs3.StatObjectOptions{})
	if err != nil {
		if isS3NotFound(err) {
			return ObjectMeta{}, ErrNotFound
		}
		return ObjectMeta{}, err
	}
	ct := info.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	return ObjectMeta{
		Key:         key,
		Size:        info.Size,
		ContentType: ct,
		UpdatedAt:   info.LastModified,
	}, nil
}

func (s *S3Store) Delete(ctx context.Context, key string) error {
	if !ValidKey(key) {
		return ErrInvalidKey
	}
	if err := s.ensureBucket(ctx); err != nil {
		return err
	}
	fullKey := s.s3Key(key)
	if _, err := s.client.StatObject(ctx, s.bucket, fullKey, hs3.StatObjectOptions{}); err != nil {
		if isS3NotFound(err) {
			return ErrNotFound
		}
		return err
	}
	return s.client.RemoveObject(ctx, s.bucket, fullKey, hs3.RemoveObjectOptions{})
}

func (s *S3Store) List(ctx context.Context, prefix string) ([]string, error) {
	if err := s.ensureBucket(ctx); err != nil {
		return nil, err
	}
	fullPrefix := s.prefix + prefix
	var keys []string
	for obj := range s.client.ListObjectsIter(ctx, s.bucket, hs3.ListObjectsOptions{Prefix: fullPrefix, Recursive: true}) {
		if obj.Err != nil {
			if isS3NotFound(obj.Err) {
				return []string{}, nil
			}
			return nil, obj.Err
		}
		rel := strings.TrimPrefix(obj.Key, s.prefix)
		if rel != "" {
			keys = append(keys, rel)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sort.Strings(keys)
	if keys == nil {
		keys = []string{}
	}
	return keys, nil
}

func (s *S3Store) PutMeta(ctx context.Context, key string, data []byte, contentType string) error {
	if !ValidKey(key) {
		return ErrInvalidKey
	}
	if len(data) > MaxMetaBytes {
		return errors.New("pkg: metadata exceeds size limit")
	}
	if err := s.ensureBucket(ctx); err != nil {
		return err
	}
	if contentType == "" {
		contentType = "application/json"
	}
	if _, err := s.client.PutObject(ctx, s.bucket, s.s3Key(key),
		bytes.NewReader(data), int64(len(data)), hs3.PutObjectOptions{ContentType: contentType}); err != nil {
		return err
	}
	if s.kv != nil {
		_ = s.kv.Set(ctx, kvMetaKey(key), data, kvMetaCacheTTL).Err()
	}
	return nil
}

func (s *S3Store) GetMeta(ctx context.Context, key string) ([]byte, error) {
	if !ValidKey(key) {
		return nil, ErrInvalidKey
	}
	if s.kv != nil {
		if cached, err := s.kv.Get(ctx, kvMetaKey(key)).Bytes(); err == nil && len(cached) > 0 {
			return cached, nil
		}
	}
	if err := s.ensureBucket(ctx); err != nil {
		return nil, err
	}
	rc, _, _, err := (hs3.Core{Client: s.client}).GetObject(ctx, s.bucket, s.s3Key(key), hs3.GetObjectOptions{})
	if err != nil {
		if isS3NotFound(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(io.LimitReader(rc, MaxMetaBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxMetaBytes {
		return nil, errors.New("pkg: stored metadata exceeds size limit")
	}
	if s.kv != nil {
		_ = s.kv.Set(ctx, kvMetaKey(key), data, kvMetaCacheTTL).Err()
	}
	return data, nil
}

func (s *S3Store) DeleteMeta(ctx context.Context, key string) error {
	if !ValidKey(key) {
		return ErrInvalidKey
	}
	if err := s.ensureBucket(ctx); err != nil {
		return err
	}
	fullKey := s.s3Key(key)
	if _, err := s.client.StatObject(ctx, s.bucket, fullKey, hs3.StatObjectOptions{}); err != nil {
		if isS3NotFound(err) {
			return ErrNotFound
		}
		return err
	}
	if err := s.client.RemoveObject(ctx, s.bucket, fullKey, hs3.RemoveObjectOptions{}); err != nil {
		return err
	}
	if s.kv != nil {
		_ = s.kv.Del(ctx, kvMetaKey(key)).Err()
	}
	return nil
}

func envFirst(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	return strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes")
}
