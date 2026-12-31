// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

// Package pkg implements a stateless, S3-backed, pure-Go multi-ecosystem
// package registry (npm/Bun, Go module proxy, Cargo sparse index, PyPI, and
// generic artifacts) with Hanzo IAM (MLDSA65 + RS256) bearer authentication
// and Pure-PQ mTLS 1.3 ZAP transport.
//
// It is designed to mount directly as a thin http.Handler plugin inside
// hanzoai/cloud (zero extra pods) or run standalone via cmd/pkg.
package pkg

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
)

const (
	// MaxMetaBytes bounds any stored metadata or index document (16 MiB).
	MaxMetaBytes = 16 << 20
	// DefaultMaxPackageBytes bounds any uploaded package archive (256 MiB).
	DefaultMaxPackageBytes = 256 << 20
)

// Sentinel errors returned by Store implementations and protocol helpers.
var (
	ErrNotFound       = errors.New("pkg: not found")
	ErrInvalidKey     = errors.New("pkg: invalid object key")
	ErrDigestMismatch = errors.New("pkg: digest mismatch")
	ErrVersionExists  = errors.New("pkg: version already exists")
)

var (
	orgRE        = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	npmNameRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,213}$`)
	versionRE    = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]{0,127}$`)
	filenameRE   = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+@~-]{0,254}$`)
	crateNameRE  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
	pypiNameRE   = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$`)
	pypiNormRE   = regexp.MustCompile(`[-_.]+`)
	goModSegRE   = regexp.MustCompile(`^[A-Za-z0-9._!~-]+$`)
	genericSegRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// ObjectMeta describes a stored package blob or artifact.
type ObjectMeta struct {
	Key         string
	Size        int64
	ContentType string
	SHA256      string
	SHA512      string
	UpdatedAt   time.Time
}

// Store is the stateless persistence contract backing Handler.
// S3Store implements Store over github.com/hanzos3/go with optional
// hanzod :9182 Pure-PQ ZAP KV (github.com/hanzokv/go/v9) metadata caching;
// MemoryStore provides a hermetic in-memory implementation for unit tests.
type Store interface {
	Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) (ObjectMeta, error)
	Get(ctx context.Context, key string) (io.ReadCloser, ObjectMeta, error)
	Stat(ctx context.Context, key string) (ObjectMeta, error)
	Delete(ctx context.Context, key string) error
	List(ctx context.Context, prefix string) ([]string, error)

	PutMeta(ctx context.Context, key string, data []byte, contentType string) error
	GetMeta(ctx context.Context, key string) ([]byte, error)
	DeleteMeta(ctx context.Context, key string) error

	// Ping verifies live backing-store reachability for deep /readyz probes.
	Ping(ctx context.Context) error
}

// ValidKey reports whether key is a safe, relative, traversal-free store key.
func ValidKey(key string) bool {
	if key == "" || len(key) > 1024 {
		return false
	}
	if strings.HasPrefix(key, "/") || strings.HasSuffix(key, "/") {
		return false
	}
	if strings.ContainsAny(key, "\\\x00\r\n") {
		return false
	}
	for seg := range strings.SplitSeq(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// ValidOrg reports whether org is a valid tenant organization namespace.
func ValidOrg(org string) bool {
	return org != "" && org != "." && org != ".." && !strings.Contains(org, "..") && orgRE.MatchString(org)
}

// ValidNPMName reports whether name is a valid npm/Bun package name segment.
func ValidNPMName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.Contains(name, "..") && npmNameRE.MatchString(name)
}

// ValidVersion reports whether ver is a valid package version identifier.
func ValidVersion(ver string) bool {
	return ver != "" && !strings.Contains(ver, "..") && versionRE.MatchString(ver)
}

// ValidFilename reports whether name is a safe single-segment artifact filename.
func ValidFilename(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.Contains(name, "..") && filenameRE.MatchString(name)
}

// ValidCrateName reports whether name conforms to Cargo crate naming rules.
func ValidCrateName(name string) bool {
	return crateNameRE.MatchString(name)
}

// ValidPyPIName reports whether name conforms to PEP 508/503 package naming.
func ValidPyPIName(name string) bool {
	return len(name) <= 128 && pypiNameRE.MatchString(name)
}

// NormalizePyPIName normalizes a PyPI project name per PEP 503.
func NormalizePyPIName(name string) string {
	return pypiNormRE.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-")
}

// ValidGoModule reports whether mod is a safe Go module path.
func ValidGoModule(mod string) bool {
	if mod == "" || len(mod) > 255 || strings.HasPrefix(mod, "/") || strings.HasSuffix(mod, "/") {
		return false
	}
	if strings.Contains(mod, "..") || strings.ContainsAny(mod, "\\\x00") {
		return false
	}
	for seg := range strings.SplitSeq(mod, "/") {
		if seg == "" || seg == "." || seg == ".." || !goModSegRE.MatchString(seg) {
			return false
		}
	}
	return true
}

// ValidGenericSegment reports whether seg is a valid generic package segment.
func ValidGenericSegment(seg string) bool {
	return seg != "" && !strings.Contains(seg, "..") && genericSegRE.MatchString(seg)
}

// CargoIndexPrefix returns the RFC 2789 Cargo sparse index path prefix for crate.
func CargoIndexPrefix(crate string) string {
	lower := strings.ToLower(crate)
	switch len(lower) {
	case 0:
		return ""
	case 1:
		return "1"
	case 2:
		return "2"
	case 3:
		return "3/" + lower[:1]
	default:
		return lower[:2] + "/" + lower[2:4]
	}
}

// OrgForGoModule derives the owning tenant org namespace for a Go module path:
//   - "github.com/<org>/<repo>..." -> "<org>"
//   - "hanzo.ai/<pkg>"             -> "hanzo"
//   - "<org>/<repo>"               -> "<org>"
func OrgForGoModule(mod string) string {
	parts := strings.Split(strings.ToLower(unescapeGoPath(mod)), "/")
	if len(parts) == 0 {
		return ""
	}
	if strings.Contains(parts[0], ".") {
		if len(parts) >= 3 && ValidOrg(parts[1]) {
			return parts[1]
		}
		if hostOrg, _, ok := strings.Cut(parts[0], "."); ok && ValidOrg(hostOrg) {
			return hostOrg
		}
		return ""
	}
	if len(parts) >= 2 && ValidOrg(parts[0]) {
		return parts[0]
	}
	return ""
}

// unescapeGoPath decodes GOPROXY bang-escaped uppercase characters ("!a" -> "A").
func unescapeGoPath(s string) string {
	if !strings.ContainsRune(s, '!') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '!' && i+1 < len(s) && s[i+1] >= 'a' && s[i+1] <= 'z' {
			b.WriteByte(s[i+1] - ('a' - 'A'))
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// SHA256Hex computes the lowercase hex SHA-256 digest of b.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// SHA512Hex computes the lowercase hex SHA-512 digest of b.
func SHA512Hex(b []byte) string {
	sum := sha512.Sum512(b)
	return hex.EncodeToString(sum[:])
}

// SHA512SRI computes the Subresource Integrity "sha512-<base64>" string of b.
func SHA512SRI(b []byte) string {
	sum := sha512.Sum512(b)
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

// SHA256SRI computes the Subresource Integrity "sha256-<base64>" string of b.
func SHA256SRI(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

// VerifyChecksums verifies optional expected SHA-256 (hex or "sha256:<hex>" or
// "sha256-<b64>") and SHA-512 (hex or "sha512:<hex>" or "sha512-<b64>") digests
// against data in constant time.
func VerifyChecksums(data []byte, expectedSHA256, expectedSHA512 string) error {
	if s := strings.TrimSpace(expectedSHA256); s != "" {
		if !matchDigest(data, s, false) {
			return ErrDigestMismatch
		}
	}
	if s := strings.TrimSpace(expectedSHA512); s != "" {
		if !matchDigest(data, s, true) {
			return ErrDigestMismatch
		}
	}
	return nil
}

// VerifySRI verifies an npm/Subresource Integrity string ("sha512-<b64>" or
// "sha256-<b64>") against data in constant time.
func VerifySRI(data []byte, sri string) error {
	sri = strings.TrimSpace(sri)
	if sri == "" {
		return nil
	}
	switch {
	case strings.HasPrefix(sri, "sha512-"):
		want := SHA512SRI(data)
		if subtle.ConstantTimeCompare([]byte(want), []byte(sri)) != 1 {
			return ErrDigestMismatch
		}
		return nil
	case strings.HasPrefix(sri, "sha256-"):
		want := SHA256SRI(data)
		if subtle.ConstantTimeCompare([]byte(want), []byte(sri)) != 1 {
			return ErrDigestMismatch
		}
		return nil
	default:
		return ErrDigestMismatch
	}
}

func matchDigest(data []byte, expected string, is512 bool) bool {
	if is512 {
		if strings.HasPrefix(expected, "sha512-") {
			return subtle.ConstantTimeCompare([]byte(SHA512SRI(data)), []byte(expected)) == 1
		}
		clean := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(expected, "sha512:"), "sha512="))
		return subtle.ConstantTimeCompare([]byte(SHA512Hex(data)), []byte(clean)) == 1
	}
	if strings.HasPrefix(expected, "sha256-") {
		return subtle.ConstantTimeCompare([]byte(SHA256SRI(data)), []byte(expected)) == 1
	}
	clean := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(expected, "sha256:"), "sha256="))
	return subtle.ConstantTimeCompare([]byte(SHA256Hex(data)), []byte(clean)) == 1
}
