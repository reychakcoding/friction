// SPDX-FileCopyrightText: 2026 The Struggle Tracker Authors
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// AuditStorage stores and retrieves raw .tar.zst audit bundles in S3/MinIO
// (via pure-Go AWS SigV4) or on local disk when S3 is unconfigured.
type AuditStorage struct {
	localDir  string
	endpoint  string
	region    string
	bucket    string
	accessKey string
	secretKey string
	client    *http.Client
}

// S3Config holds optional S3/MinIO settings.
type S3Config struct {
	Endpoint  string
	Region    string
	Bucket    string
	AccessKey string
	SecretKey string
	LocalDir  string
}

// NewAuditStorage builds an AuditStorage instance. Always keeps localDir ready
// as a zero-dependency fallback when S3 credentials are absent or unreachable.
func NewAuditStorage(cfg S3Config) (*AuditStorage, error) {
	if cfg.LocalDir == "" {
		cfg.LocalDir = "./data/audits"
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	if err := os.MkdirAll(cfg.LocalDir, 0o700); err != nil {
		return nil, fmt.Errorf("api: create audit storage dir: %w", err)
	}
	return &AuditStorage{
		localDir:  cfg.LocalDir,
		endpoint:  strings.TrimRight(cfg.Endpoint, "/"),
		region:    cfg.Region,
		bucket:    cfg.Bucket,
		accessKey: cfg.AccessKey,
		secretKey: cfg.SecretKey,
		client:    &http.Client{Timeout: 15 * time.Second},
	}, nil
}

func (a *AuditStorage) s3Enabled() bool {
	return a.endpoint != "" && a.bucket != "" && a.accessKey != "" && a.secretKey != ""
}

// Put stores bundle bytes under key and returns the backend name ("s3" or "local").
func (a *AuditStorage) Put(ctx context.Context, key string, data []byte) (string, error) {
	cleanKey := filepath.Base(key)
	if a.s3Enabled() {
		if err := a.putS3(ctx, cleanKey, data); err == nil {
			return "s3", nil
		}
	}
	dst := filepath.Join(a.localDir, cleanKey)
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		return "", fmt.Errorf("api: write audit bundle locally: %w", err)
	}
	return "local", nil
}

// Get retrieves bundle bytes for key from the recorded backend.
func (a *AuditStorage) Get(ctx context.Context, backend, key string) ([]byte, error) {
	cleanKey := filepath.Base(key)
	if backend == "s3" && a.s3Enabled() {
		if data, err := a.getS3(ctx, cleanKey); err == nil {
			return data, nil
		}
	}
	return os.ReadFile(filepath.Join(a.localDir, cleanKey))
}

func (a *AuditStorage) putS3(ctx context.Context, key string, data []byte) error {
	target := fmt.Sprintf("%s/%s/%s", a.endpoint, a.bucket, url.PathEscape(key))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/zstd")
	a.signSigV4(req, data, time.Now().UTC())
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("s3 PUT status %d", resp.StatusCode)
	}
	return nil
}

func (a *AuditStorage) getS3(ctx context.Context, key string) ([]byte, error) {
	target := fmt.Sprintf("%s/%s/%s", a.endpoint, a.bucket, url.PathEscape(key))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	a.signSigV4(req, nil, time.Now().UTC())
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("s3 GET status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 50*1024*1024))
}

// signSigV4 signs a path-style S3/MinIO HTTP request using AWS Signature v4.
func (a *AuditStorage) signSigV4(req *http.Request, payload []byte, now time.Time) {
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadHash := sha256HexBytes(payload)

	req.Header.Set("Host", req.URL.Host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n",
		req.URL.Host, payloadHash, amzDate)
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalRequest := strings.Join([]string{
		req.Method,
		req.URL.EscapedPath(),
		req.URL.RawQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, a.region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256HexBytes([]byte(canonicalRequest)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+a.secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, a.region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	auth := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		a.accessKey, scope, signedHeaders, sig)
	req.Header.Set("Authorization", auth)
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func sha256HexBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
