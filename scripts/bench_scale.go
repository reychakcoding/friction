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

//go:build ignore

// Reproducible load test simulating 15,488 MAU / 109,759 hours/month scale
// (~50+ signed heartbeat batch requests/sec) against a running struggle-server.
//
// Usage:
//   go run scripts/bench_scale.go -url http://127.0.0.1:8080 -token stk_... -requests 500 -concurrency 20
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hackclub/struggle-tracker/internal/daemon"
	"github.com/hackclub/struggle-tracker/internal/protocol"
)

func main() {
	baseURL := flag.String("url", "http://127.0.0.1:8080", "struggle-server base URL")
	token := flag.String("token", "", "API token for HMAC signing")
	totalReqs := flag.Int("requests", 500, "total signed HeartbeatBatch requests to send")
	concurrency := flag.Int("concurrency", 20, "concurrent worker goroutines")
	bucketsPerBatch := flag.Int("buckets", 5, "ScoredBucket rows per batch")
	flag.Parse()

	if *token == "" {
		fmt.Println("usage: go run scripts/bench_scale.go -url http://127.0.0.1:8080 -token <api_token>")
		return
	}

	endpoint := strings.TrimRight(*baseURL, "/") + "/api/v1/heartbeats"
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        *concurrency * 2,
			MaxIdleConnsPerHost: *concurrency * 2,
		},
	}

	var (
		mu        sync.Mutex
		latencies = make([]time.Duration, 0, *totalReqs)
		okCount   atomic.Int64
		errCount  atomic.Int64
		counter   atomic.Int64
	)

	baseTS := time.Now().UTC().Truncate(time.Minute).Add(-time.Duration(*totalReqs**bucketsPerBatch) * time.Minute)
	start := time.Now()

	var wg sync.WaitGroup
	jobs := make(chan int, *totalReqs)
	for i := 0; i < *totalReqs; i++ {
		jobs <- i
	}
	close(jobs)

	for w := 0; w < *concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				buckets := make([]protocol.ScoredBucket, *bucketsPerBatch)
				for j := 0; j < *bucketsPerBatch; j++ {
					seq := counter.Add(1)
					buckets[j] = protocol.ScoredBucket{
						BucketTS:         baseTS.Add(time.Duration(seq) * time.Minute),
						ProjectID:        fmt.Sprintf("bench_%060x", idx%10),
						ProjectName:      fmt.Sprintf("bench-repo-%d", idx%10),
						EffectiveSeconds: 60,
						Multiplier:       1.0,
						Category:         protocol.CategoryManualCoding,
						EditCount:        3,
						FilesTouched:     2,
						AICalls:          1,
						CmdRuns:          1,
						TrustFlags:       []string{},
					}
				}

				batch, err := daemon.BuildSignedBatch(buckets, *token, time.Now().UTC())
				if err != nil {
					errCount.Add(1)
					continue
				}
				body, _ := json.Marshal(batch)

				t0 := time.Now()
				req, _ := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+*token)
				resp, err := client.Do(req)
				dur := time.Since(t0)

				if err != nil {
					errCount.Add(1)
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()

				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					okCount.Add(1)
					mu.Lock()
					latencies = append(latencies, dur)
					mu.Unlock()
				} else {
					errCount.Add(1)
				}
			}
		}()
	}

	wg.Wait()
	elapsed := time.Since(start)

	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	pct := func(p float64) time.Duration {
		if len(latencies) == 0 {
			return 0
		}
		idx := int(float64(len(latencies)-1) * p)
		return latencies[idx]
	}

	rps := float64(okCount.Load()) / elapsed.Seconds()
	fmt.Printf("=== Struggle Tracker Scale Benchmark ===\n")
	fmt.Printf("Target:       %s\n", endpoint)
	fmt.Printf("Requests:     %d ok / %d err (concurrency=%d, buckets/batch=%d)\n",
		okCount.Load(), errCount.Load(), *concurrency, *bucketsPerBatch)
	fmt.Printf("Elapsed:      %s\n", elapsed.Round(time.Millisecond))
	fmt.Printf("Throughput:   %.1f req/sec (%.1f buckets/sec)\n", rps, rps*float64(*bucketsPerBatch))
	fmt.Printf("Latency p50:  %s\n", pct(0.50).Round(time.Microsecond))
	fmt.Printf("Latency p95:  %s\n", pct(0.95).Round(time.Microsecond))
	fmt.Printf("Latency p99:  %s\n", pct(0.99).Round(time.Microsecond))
}
