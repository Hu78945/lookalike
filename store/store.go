// Package store keeps domains, brands and verdicts in PostgreSQL. Every
// tenant-scoped query runs in a transaction with app.tenant set, so row-level
// security, not application code, decides which rows a tenant can touch.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"time"

	"github.com/Hu78945/lookalike/detect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schema string

// Migrate applies the schema as an admin (owner) role and lets the
// unprivileged lookalike_app role log in with appPassword.
func Migrate(ctx context.Context, admin *pgxpool.Pool, appPassword string) error {
	if _, err := admin.Exec(ctx, schema); err != nil {
		return fmt.Errorf("schema: %w", err)
	}
	var stmt string
	if err := admin.QueryRow(ctx, "SELECT format('ALTER ROLE lookalike_app LOGIN PASSWORD %L', $1::text)", appPassword).Scan(&stmt); err != nil {
		return err
	}
	_, err := admin.Exec(ctx, stmt)
	return err
}

// AppURL turns an admin connection string into the lookalike_app one.
func AppURL(adminURL, appPassword string) (string, error) {
	u, err := url.Parse(adminURL)
	if err != nil {
		return "", err
	}
	u.User = url.UserPassword("lookalike_app", appPassword)
	return u.String(), nil
}

// CreateTenant registers a tenant (admin connection) and returns its bearer
// token. Only the token's SHA-256 is stored.
func CreateTenant(ctx context.Context, admin *pgxpool.Pool, id string) (string, error) {
	b := make([]byte, 32)
	rand.Read(b)
	token := hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(token))
	_, err := admin.Exec(ctx, "INSERT INTO tenants (id, api_key_hash) VALUES ($1, $2)", id, sum[:])
	return token, err
}

// Store is the application's view of the database, as lookalike_app.
type Store struct{ Pool *pgxpool.Pool }

// Open connects with the unprivileged application role.
func Open(ctx context.Context, url string) (*Store, error) {
	p, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	return &Store{p}, p.Ping(ctx)
}

var ErrUnknownToken = errors.New("unknown token")

// Tenant resolves a bearer token to its tenant id.
func (s *Store) Tenant(ctx context.Context, token string) (string, error) {
	sum := sha256.Sum256([]byte(token))
	var id string
	err := s.Pool.QueryRow(ctx, "SELECT id FROM tenants WHERE api_key_hash = $1", sum[:]).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrUnknownToken
	}
	return id, err
}

// asTenant runs fn in a transaction that RLS scopes to tenant. Writers also
// take a per-tenant advisory lock that serializes ingest and re-check, so a
// batch scored with an old brand list can't land after a re-check with the new one.
func (s *Store) asTenant(ctx context.Context, tenant string, write bool, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.tenant', $1, true)", tenant); err != nil {
			return err
		}
		if write {
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", tenant); err != nil {
				return err
			}
		}
		return fn(tx)
	})
}

func loadBrands(ctx context.Context, tx pgx.Tx) ([]detect.Brand, error) {
	rows, err := tx.Query(ctx, "SELECT name, domains FROM brands ORDER BY name")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (detect.Brand, error) {
		var b detect.Brand
		return b, r.Scan(&b.Name, &b.Domains)
	})
}

type scored struct {
	domain, brand string
	score         float32
	evidence      []byte
}

func score(det *detect.Detector, doms []detect.Domain) []scored {
	var out []scored
	for _, d := range doms {
		for _, m := range det.Check(d) {
			ev, _ := json.Marshal(m.Evidence)
			out = append(out, scored{d.ASCII, m.Brand, float32(m.Score), ev})
		}
	}
	return out
}

// IngestResult counts what one batch did.
type IngestResult struct {
	Domains     int `json:"domains"`      // valid, distinct in the batch
	Invalid     int `json:"invalid"`      // lines that don't parse as a domain
	NewVerdicts int `json:"new_verdicts"` // rows actually inserted; 0 on a redelivery
}

// Ingest records newly registered domains and scores them against every
// tenant's brands. Safe to call again with the same batch: the domain and
// verdict primary keys plus ON CONFLICT DO NOTHING make it idempotent.
func (s *Store) Ingest(ctx context.Context, raw []string) (IngestResult, error) {
	var res IngestResult
	seen := map[string]bool{}
	var doms []detect.Domain
	var names []string
	for _, r := range raw {
		d, err := detect.Parse(r)
		if err != nil {
			res.Invalid++
			continue
		}
		if !seen[d.ASCII] {
			seen[d.ASCII] = true
			doms, names = append(doms, d), append(names, d.ASCII)
		}
	}
	res.Domains = len(doms)
	if len(doms) == 0 {
		return res, nil
	}
	if _, err := s.Pool.Exec(ctx, "INSERT INTO domains (domain) SELECT unnest($1::text[]) ON CONFLICT DO NOTHING", names); err != nil {
		return res, err
	}
	rows, err := s.Pool.Query(ctx, "SELECT id FROM tenants ORDER BY id")
	if err != nil {
		return res, err
	}
	tenants, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return res, err
	}
	for _, t := range tenants {
		err := s.asTenant(ctx, t, true, func(tx pgx.Tx) error {
			// ponytail: brands reloaded per tenant per batch; cache with a version column if tenants x batches gets large.
			brands, err := loadBrands(ctx, tx)
			if err != nil || len(brands) == 0 {
				return err
			}
			v := score(detect.New(brands), doms)
			if len(v) == 0 {
				return nil
			}
			var d, b []string
			var sc []float32
			var ev [][]byte
			for _, x := range v {
				d, b, sc, ev = append(d, x.domain), append(b, x.brand), append(sc, x.score), append(ev, x.evidence)
			}
			tag, err := tx.Exec(ctx, `
				INSERT INTO verdicts (tenant_id, domain, brand, score, evidence)
				SELECT current_setting('app.tenant'), d, b, s, e
				FROM unnest($1::text[], $2::text[], $3::real[], $4::jsonb[]) AS t(d, b, s, e)
				ON CONFLICT (tenant_id, domain, brand) DO NOTHING`, d, b, sc, ev)
			res.NewVerdicts += int(tag.RowsAffected())
			return err
		})
		if err != nil {
			return res, fmt.Errorf("tenant %s: %w", t, err)
		}
	}
	return res, nil
}

// Change is one verdict that a re-check added, updated or removed.
type Change struct {
	Op     string  `json:"op"` // added | updated | removed
	Domain string  `json:"domain"`
	Brand  string  `json:"brand"`
	Score  float32 `json:"score"`
}

// SetBrands replaces a tenant's brand list and re-checks every known domain
// in the same transaction, returning only the verdicts that changed.
func (s *Store) SetBrands(ctx context.Context, tenant string, brands []detect.Brand) ([]Change, error) {
	var changes []Change
	err := s.asTenant(ctx, tenant, true, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "DELETE FROM brands"); err != nil {
			return err
		}
		for _, b := range brands {
			if b.Domains == nil {
				b.Domains = []string{}
			}
			if _, err := tx.Exec(ctx, "INSERT INTO brands (tenant_id, name, domains) VALUES (current_setting('app.tenant'), $1, $2)", b.Name, b.Domains); err != nil {
				return err
			}
		}
		var err error
		changes, err = recheck(ctx, tx)
		return err
	})
	return changes, err
}

// Recheck re-scores every known domain against the tenant's current brands.
func (s *Store) Recheck(ctx context.Context, tenant string) ([]Change, error) {
	var changes []Change
	err := s.asTenant(ctx, tenant, true, func(tx pgx.Tx) (err error) {
		changes, err = recheck(ctx, tx)
		return err
	})
	return changes, err
}

func recheck(ctx context.Context, tx pgx.Tx) ([]Change, error) {
	brands, err := loadBrands(ctx, tx)
	if err != nil {
		return nil, err
	}
	// ponytail: re-scores the whole domains table in memory; for millions of
	// domains, prefilter by brand skeleton n-grams and page through it.
	rows, err := tx.Query(ctx, "SELECT domain FROM domains")
	if err != nil {
		return nil, err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	var doms []detect.Domain
	for _, n := range names {
		if d, err := detect.Parse(n); err == nil {
			doms = append(doms, d)
		}
	}
	fresh := score(detect.New(brands), doms)

	if _, err := tx.Exec(ctx, "CREATE TEMP TABLE fresh (domain text, brand text, score real, evidence jsonb) ON COMMIT DROP"); err != nil {
		return nil, err
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"fresh"}, []string{"domain", "brand", "score", "evidence"},
		pgx.CopyFromSlice(len(fresh), func(i int) ([]any, error) {
			return []any{fresh[i].domain, fresh[i].brand, fresh[i].score, fresh[i].evidence}, nil
		})); err != nil {
		return nil, err
	}
	var changes []Change
	collect := func(sql string) error {
		rows, err := tx.Query(ctx, sql)
		if err != nil {
			return err
		}
		c, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Change])
		changes = append(changes, c...)
		return err
	}
	// Upsert, but only touch rows whose score or evidence actually differs:
	// unchanged verdicts produce no write and no change event.
	if err := collect(`
		INSERT INTO verdicts AS v (tenant_id, domain, brand, score, evidence)
		SELECT current_setting('app.tenant'), domain, brand, score, evidence FROM fresh
		ON CONFLICT (tenant_id, domain, brand) DO UPDATE
		SET score = excluded.score, evidence = excluded.evidence, checked_at = now()
		WHERE v.score IS DISTINCT FROM excluded.score OR v.evidence IS DISTINCT FROM excluded.evidence
		RETURNING CASE WHEN xmax = 0 THEN 'added' ELSE 'updated' END, domain, brand, score`); err != nil {
		return nil, err
	}
	if err := collect(`
		DELETE FROM verdicts v
		WHERE NOT EXISTS (SELECT 1 FROM fresh f WHERE f.domain = v.domain AND f.brand = v.brand)
		RETURNING 'removed', domain, brand, score`); err != nil {
		return nil, err
	}
	sort.Slice(changes, func(i, j int) bool {
		a, b := changes[i], changes[j]
		return a.Domain+"\x00"+a.Brand < b.Domain+"\x00"+b.Brand
	})
	return changes, nil
}

// Verdict is a stored verdict as the API returns it.
type Verdict struct {
	Domain    string          `json:"domain"`
	Brand     string          `json:"brand"`
	Score     float32         `json:"score"`
	Evidence  json.RawMessage `json:"evidence"`
	CheckedAt time.Time       `json:"checked_at"`
}

// Verdicts lists a tenant's verdicts, newest first; domain filters to one
// registrable domain when non-empty.
func (s *Store) Verdicts(ctx context.Context, tenant, domain string, limit int) ([]Verdict, error) {
	var out []Verdict
	err := s.asTenant(ctx, tenant, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT domain, brand, score, evidence, checked_at FROM verdicts
			WHERE $1 = '' OR domain = $1
			ORDER BY checked_at DESC, domain, brand LIMIT $2`, domain, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Verdict])
		return err
	})
	return out, err
}
