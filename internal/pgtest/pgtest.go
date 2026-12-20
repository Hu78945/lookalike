// Package pgtest gives integration tests a fresh, migrated database.
// Tests skip unless TEST_DATABASE_URL points at a Postgres admin login.
package pgtest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"testing"

	"github.com/Hu78945/lookalike/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

const appPassword = "test-app-password"

// New creates a throwaway database, applies the schema and returns an admin
// pool (bypasses RLS, for assertions) and a Store connected as lookalike_app.
func New(t testing.TB) (admin *pgxpool.Pool, s *store.Store) {
	t.Helper()
	base := os.Getenv("TEST_DATABASE_URL")
	if base == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	root, err := pgxpool.New(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("lookalike_test_%d", rand.Uint32())
	if _, err := root.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(base)
	u.Path = "/" + name
	if admin, err = pgxpool.New(ctx, u.String()); err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx, admin, appPassword); err != nil {
		t.Fatal(err)
	}
	appURL, _ := store.AppURL(u.String(), appPassword)
	if s, err = store.Open(ctx, appURL); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Pool.Close()
		admin.Close()
		root.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)")
		root.Close()
	})
	return admin, s
}
