package store_test

import (
	"bufio"
	"context"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/Hu78945/lookalike/detect"
	"github.com/Hu78945/lookalike/internal/pgtest"
	"github.com/Hu78945/lookalike/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ctx = context.Background()

// corpus is every domain of the labelled set: ~1k lookalikes, ~3k benign.
func corpus(t testing.TB) []string {
	f, err := os.Open("../detect/testdata/labelled.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Scan()
	for sc.Scan() {
		out = append(out, strings.SplitN(sc.Text(), "\t", 2)[0])
	}
	return out
}

func setup(t *testing.T) (*pgxpool.Pool, *store.Store) {
	admin, s := pgtest.New(t)
	for tenant, brands := range map[string][]detect.Brand{
		"acme":   {{Name: "paypal", Domains: []string{"paypal.com"}}, {Name: "netflix", Domains: []string{"netflix.com"}}},
		"globex": {{Name: "paypal", Domains: []string{"paypal.com"}}, {Name: "coinbase", Domains: []string{"coinbase.com"}}},
	} {
		if _, err := store.CreateTenant(ctx, admin, tenant); err != nil {
			t.Fatal(err)
		}
		if _, err := s.SetBrands(ctx, tenant, brands); err != nil {
			t.Fatal(err)
		}
	}
	return admin, s
}

func count(t *testing.T, admin *pgxpool.Pool, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := admin.QueryRow(ctx, sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestDuplicateDelivery(t *testing.T) {
	admin, s := setup(t)
	batch := corpus(t)
	batch = append(batch, batch[:500]...) // duplicates inside one batch too
	first, err := s.Ingest(ctx, batch)
	if err != nil {
		t.Fatal(err)
	}
	rows := count(t, admin, "SELECT count(*) FROM verdicts")
	if first.NewVerdicts != rows || rows == 0 {
		t.Fatalf("first delivery: %d new, %d rows", first.NewVerdicts, rows)
	}

	// Redeliver the whole batch 8 times, concurrently, as an at-least-once
	// consumer would after crashes and rebalances.
	var wg sync.WaitGroup
	var mu sync.Mutex
	redelivered := 0
	for range 8 {
		wg.Go(func() {
			r, err := s.Ingest(ctx, batch)
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			redelivered += r.NewVerdicts
			mu.Unlock()
		})
	}
	wg.Wait()
	after := count(t, admin, "SELECT count(*) FROM verdicts")
	t.Logf("first delivery: %d lines, %d distinct domains, %d verdicts; 8 concurrent redeliveries: %d new verdicts, %d rows after",
		len(batch), first.Domains, first.NewVerdicts, redelivered, after)
	if redelivered != 0 || after != rows {
		t.Fatalf("duplicates: redelivered=%d rows %d -> %d", redelivered, rows, after)
	}
}

func TestRecheckEmitsOnlyChanges(t *testing.T) {
	admin, s := setup(t)
	if _, err := s.Ingest(ctx, corpus(t)); err != nil {
		t.Fatal(err)
	}
	acme := []detect.Brand{{Name: "paypal", Domains: []string{"paypal.com"}}, {Name: "netflix", Domains: []string{"netflix.com"}}}
	before := count(t, admin, "SELECT count(*) FROM verdicts WHERE tenant_id = 'acme'")

	same, err := s.SetBrands(ctx, "acme", acme)
	if err != nil || len(same) != 0 {
		t.Fatalf("unchanged brand list emitted %d changes (%v)", len(same), err)
	}

	added, err := s.SetBrands(ctx, "acme", append(acme, detect.Brand{Name: "dropbox", Domains: []string{"dropbox.com"}}))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range added {
		if c.Op != "added" || c.Brand != "dropbox" {
			t.Fatalf("adding a brand emitted %+v", c)
		}
	}

	// Declaring paypal.xyz official must clear exactly that verdict.
	acme[0].Domains = append(acme[0].Domains, "paypal.xyz")
	official, err := s.SetBrands(ctx, "acme", append(acme, detect.Brand{Name: "dropbox", Domains: []string{"dropbox.com"}}))
	if err != nil {
		t.Fatal(err)
	}
	if len(official) != 1 || official[0] != (store.Change{Op: "removed", Domain: "paypal.xyz", Brand: "paypal", Score: 0.9}) {
		t.Fatalf("official-domain change emitted %+v", official)
	}

	removed, err := s.SetBrands(ctx, "acme", acme)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != len(added) {
		t.Fatalf("removing dropbox: %d removed, %d had been added", len(removed), len(added))
	}
	for _, c := range removed {
		if c.Op != "removed" || c.Brand != "dropbox" {
			t.Fatalf("removing a brand emitted %+v", c)
		}
	}
	other := count(t, admin, "SELECT count(*) FROM verdicts WHERE tenant_id = 'globex'")
	t.Logf("acme had %d verdicts over %d domains; same list: %d changes; +dropbox: %d added; paypal.xyz made official: %d removed; -dropbox: %d removed; globex untouched at %d",
		before, count(t, admin, "SELECT count(*) FROM domains"), len(same), len(added), len(official), len(removed), other)
	if len(added) == 0 {
		t.Fatal("corpus has no dropbox lookalikes")
	}
}

func TestRowLevelSecurity(t *testing.T) {
	admin, s := setup(t)
	if _, err := s.Ingest(ctx, corpus(t)); err != nil {
		t.Fatal(err)
	}
	visible := func(tenant string) int {
		var n int
		err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
			if tenant != "" {
				tx.Exec(ctx, "SELECT set_config('app.tenant', $1, true)", tenant)
			}
			return tx.QueryRow(ctx, "SELECT count(*) FROM verdicts").Scan(&n)
		})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := visible(""); n != 0 {
		t.Fatalf("no tenant set: app role sees %d rows", n)
	}
	for _, tenant := range []string{"acme", "globex"} {
		want := count(t, admin, "SELECT count(*) FROM verdicts WHERE tenant_id = $1", tenant)
		if got := visible(tenant); got != want || want == 0 {
			t.Fatalf("%s sees %d rows, owns %d", tenant, got, want)
		}
	}
	// Writing a row for another tenant is rejected by WITH CHECK.
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		tx.Exec(ctx, "SELECT set_config('app.tenant', 'acme', true)")
		_, err := tx.Exec(ctx, "INSERT INTO verdicts (tenant_id, domain, brand, score, evidence) VALUES ('globex', 'paypal.xyz', 'x', 1, '[]')")
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Fatalf("cross-tenant insert: %v", err)
	}
	// And so is deleting or updating one: the rows are invisible.
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		tx.Exec(ctx, "SELECT set_config('app.tenant', 'acme', true)")
		tag, err := tx.Exec(ctx, "DELETE FROM verdicts WHERE tenant_id = 'globex'")
		if tag.RowsAffected() != 0 {
			t.Errorf("acme deleted %d globex rows", tag.RowsAffected())
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
