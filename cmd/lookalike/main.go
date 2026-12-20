// Command lookalike detects lookalike domains of tenants' brands.
//
//	lookalike migrate              apply schema (ADMIN_DATABASE_URL, APP_PASSWORD)
//	lookalike tenant <id>          create a tenant, print its API token (ADMIN_DATABASE_URL)
//	lookalike ingest [file]        ingest one domain per line from file or stdin
//	lookalike consume              ingest from Kafka (KAFKA_BROKERS, KAFKA_TOPIC, KAFKA_GROUP)
//	lookalike recheck <tenant>     re-score all domains, print changed verdicts as JSON lines
//	lookalike serve                evidence API on ADDR (default :8080)
//
// Everything but migrate and tenant connects as lookalike_app via DATABASE_URL.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Hu78945/lookalike/api"
	"github.com/Hu78945/lookalike/feed"
	"github.com/Hu78945/lookalike/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: lookalike migrate|tenant|ingest|consume|recheck|serve")
	}
	switch args[0] {
	case "migrate", "tenant":
		admin, err := pgxpool.New(ctx, os.Getenv("ADMIN_DATABASE_URL"))
		if err != nil {
			return err
		}
		defer admin.Close()
		if args[0] == "migrate" {
			return store.Migrate(ctx, admin, env("APP_PASSWORD", "lookalike"))
		}
		if len(args) < 2 {
			return fmt.Errorf("usage: lookalike tenant <id>")
		}
		token, err := store.CreateTenant(ctx, admin, args[1])
		fmt.Println(token)
		return err
	}

	s, err := store.Open(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer s.Pool.Close()
	ingest := func(ctx context.Context, d []string) error {
		r, err := s.Ingest(ctx, d)
		slog.Info("batch", "lines", len(d), "domains", r.Domains, "invalid", r.Invalid, "new_verdicts", r.NewVerdicts)
		return err
	}

	switch args[0] {
	case "ingest":
		var in io.Reader = os.Stdin
		if len(args) > 1 && args[1] != "-" {
			f, err := os.Open(args[1])
			if err != nil {
				return err
			}
			defer f.Close()
			in = f
		}
		return feed.Lines(ctx, in, 1000, ingest)
	case "consume":
		return feed.Kafka(ctx, strings.Split(env("KAFKA_BROKERS", "localhost:9092"), ","),
			env("KAFKA_TOPIC", "new-domains"), env("KAFKA_GROUP", "lookalike"), ingest)
	case "recheck":
		if len(args) < 2 {
			return fmt.Errorf("usage: lookalike recheck <tenant>")
		}
		changes, err := s.Recheck(ctx, args[1])
		enc := json.NewEncoder(os.Stdout)
		for _, c := range changes {
			enc.Encode(c)
		}
		return err
	case "serve":
		srv := &http.Server{Addr: env("ADDR", ":8080"), Handler: api.Handler(s), ReadHeaderTimeout: 5 * time.Second}
		go func() {
			<-ctx.Done()
			shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			srv.Shutdown(shut)
		}()
		slog.Info("listening", "addr", srv.Addr)
		if err := srv.ListenAndServe(); err != http.ErrServerClosed {
			return err
		}
		return nil
	}
	return fmt.Errorf("unknown command %q", args[0])
}
