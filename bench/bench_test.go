// Package bench measures ingest throughput, re-check time and API latency
// against a real Postgres. Not part of the normal test run:
//
//	BENCH=1 TEST_DATABASE_URL=postgres://... go test ./bench -run Bench -v -timeout 30m
package bench

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Hu78945/lookalike/api"
	"github.com/Hu78945/lookalike/detect"
	"github.com/Hu78945/lookalike/internal/pgtest"
	"github.com/Hu78945/lookalike/store"
)

const (
	tenants  = 5
	nDomains = 200_000
	batch    = 1000
	requests = 20_000
	workers  = 16
)

func TestBench(t *testing.T) {
	if os.Getenv("BENCH") == "" {
		t.Skip("set BENCH=1")
	}
	ctx := context.Background()
	admin, s := pgtest.New(t)
	var brands []detect.Brand
	b, _ := os.ReadFile("../detect/testdata/brands.json")
	json.Unmarshal(b, &brands)
	var tokens []string
	for i := range tenants {
		tok, err := store.CreateTenant(ctx, admin, fmt.Sprintf("tenant%d", i))
		if err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, tok)
		if _, err := s.SetBrands(ctx, fmt.Sprintf("tenant%d", i), brands); err != nil {
			t.Fatal(err)
		}
	}

	// Feed: the labelled set's lookalikes and benign domains, padded with
	// random word-pair domains to nDomains.
	f, _ := os.Open("../detect/testdata/labelled.tsv")
	sc := bufio.NewScanner(f)
	sc.Scan()
	var dom []string
	for sc.Scan() {
		dom = append(dom, strings.SplitN(sc.Text(), "\t", 2)[0])
	}
	f.Close()
	words := strings.Fields("blue green river stone oak pine valley hill lake bay north south summit meadow garden market bakery cafe studio media labs works group cloud data smart bright prime city home craft print book music art travel road bridge ocean coast sun moon star gold silver dental legal health pet fresh happy royal grand nova vista terra solar coffee tea pizza")
	tlds := []string{"com", "net", "org", "xyz", "top", "shop", "online", "info"}
	r := rand.New(rand.NewPCG(1, 2))
	for len(dom) < nDomains {
		dom = append(dom, fmt.Sprintf("%s%s%d.%s", words[r.IntN(len(words))], words[r.IntN(len(words))], r.IntN(100000), tlds[r.IntN(len(tlds))]))
	}

	det := detect.New(brands)
	start := time.Now()
	for _, d := range dom {
		p, _ := detect.Parse(d)
		det.Check(p)
	}
	pure := time.Since(start)

	ingest := func() (time.Duration, int) {
		start := time.Now()
		n := 0
		for i := 0; i < len(dom); i += batch {
			res, err := s.Ingest(ctx, dom[i:min(i+batch, len(dom))])
			if err != nil {
				t.Fatal(err)
			}
			n += res.NewVerdicts
		}
		return time.Since(start), n
	}
	first, verdicts := ingest()
	again, dup := ingest()

	start = time.Now()
	changes, err := s.Recheck(ctx, "tenant0")
	if err != nil || len(changes) != 0 {
		t.Fatalf("recheck: %v, %d changes", err, len(changes))
	}
	recheck := time.Since(start)

	srv := httptest.NewServer(api.Handler(s))
	defer srv.Close()
	var flagged []string
	rows, _ := admin.Query(ctx, "SELECT DISTINCT domain FROM verdicts")
	for rows.Next() {
		var d string
		rows.Scan(&d)
		flagged = append(flagged, d)
	}
	rows.Close()
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: workers}}
	latency := func(path func(i int) string) (p50, p95, p99 time.Duration, rps float64) {
		lat := make([]time.Duration, requests)
		var wg sync.WaitGroup
		start := time.Now()
		for w := range workers {
			wg.Go(func() {
				for i := w; i < requests; i += workers {
					req, _ := http.NewRequest("GET", srv.URL+path(i), nil)
					req.Header.Set("Authorization", "Bearer "+tokens[i%tenants])
					t0 := time.Now()
					res, err := client.Do(req)
					if err != nil || res.StatusCode != 200 {
						t.Errorf("%s: %v %v", path(i), err, res.Status)
						return
					}
					var sink map[string]any
					json.NewDecoder(res.Body).Decode(&sink)
					res.Body.Close()
					lat[i] = time.Since(t0)
				}
			})
		}
		wg.Wait()
		el := time.Since(start)
		slices.Sort(lat)
		return lat[requests/2], lat[requests*95/100], lat[requests*99/100], float64(requests) / el.Seconds()
	}
	ap50, ap95, ap99, arps := latency(func(i int) string { return "/v1/verdicts/" + flagged[i%len(flagged)] })
	lp50, lp95, lp99, lrps := latency(func(int) string { return "/v1/verdicts?limit=100" })

	var pgv string
	admin.QueryRow(ctx, "SHOW server_version").Scan(&pgv)
	t.Logf("env: %s/%s, %d CPUs, Go %s, Postgres %s on the same machine", runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), runtime.Version(), pgv)
	t.Logf("workload: %d domains, %d tenants x %d brands, batches of %d, one ingest goroutine", len(dom), tenants, len(brands), batch)
	t.Logf("detection only (no DB): %.0f domains/s (%d domain x brand checks/s)", float64(len(dom))/pure.Seconds(), int(float64(len(dom)*len(brands))/pure.Seconds()))
	t.Logf("ingest: %.0f domains/s (%.1fs), %d verdicts", float64(len(dom))/first.Seconds(), first.Seconds(), verdicts)
	t.Logf("full redelivery: %.0f domains/s (%.1fs), %d new verdicts", float64(len(dom))/again.Seconds(), again.Seconds(), dup)
	t.Logf("re-check one tenant over all %d domains, nothing changed: %v, 0 changes", len(dom), recheck.Round(time.Millisecond))
	t.Logf("GET /v1/verdicts/{domain}: p50 %v p95 %v p99 %v, %.0f req/s (%d requests, %d concurrent)", ap50.Round(time.Microsecond), ap95.Round(time.Microsecond), ap99.Round(time.Microsecond), arps, requests, workers)
	t.Logf("GET /v1/verdicts?limit=100: p50 %v p95 %v p99 %v, %.0f req/s", lp50.Round(time.Microsecond), lp95.Round(time.Microsecond), lp99.Round(time.Microsecond), lrps)
}
