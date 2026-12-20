// Package api is the tenant-facing evidence API. Every route resolves the
// bearer token to a tenant, and the store's row-level security does the rest.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/Hu78945/lookalike/detect"
	"github.com/Hu78945/lookalike/store"
)

type ctxKey struct{}

// Handler returns the HTTP API:
//
//	GET /healthz
//	GET /v1/verdicts?limit=N       the caller's verdicts, newest first
//	GET /v1/verdicts/{domain}      the caller's verdicts for one domain, 404 if none
//	PUT /v1/brands                 replace the brand list; re-checks and returns only changed verdicts
func Handler(s *store.Store) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	auth := func(h http.HandlerFunc) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			tenant, err := s.Tenant(r.Context(), token)
			if !ok || errors.Is(err, store.ErrUnknownToken) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if err != nil {
				fail(w, err)
				return
			}
			h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, tenant)))
		})
	}
	tenant := func(r *http.Request) string { return r.Context().Value(ctxKey{}).(string) }

	mux.Handle("GET /v1/verdicts", auth(func(w http.ResponseWriter, r *http.Request) {
		limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
		if err != nil || limit <= 0 || limit > 1000 {
			limit = 100
		}
		v, err := s.Verdicts(r.Context(), tenant(r), "", limit)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, map[string]any{"verdicts": nonNil(v)})
	}))

	mux.Handle("GET /v1/verdicts/{domain}", auth(func(w http.ResponseWriter, r *http.Request) {
		d, err := detect.Parse(r.PathValue("domain"))
		if err != nil {
			http.Error(w, "invalid domain", http.StatusBadRequest)
			return
		}
		v, err := s.Verdicts(r.Context(), tenant(r), d.ASCII, 100)
		if err != nil {
			fail(w, err)
			return
		}
		if len(v) == 0 {
			http.Error(w, "not found", http.StatusNotFound) // same answer whether it's clean or another tenant's
			return
		}
		writeJSON(w, map[string]any{"domain": d.ASCII, "unicode": d.Unicode, "verdicts": v})
	}))

	mux.Handle("PUT /v1/brands", auth(func(w http.ResponseWriter, r *http.Request) {
		var brands []detect.Brand
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&brands); err != nil {
			http.Error(w, "body must be a JSON array of {name, domains}", http.StatusBadRequest)
			return
		}
		if msg := validate(brands); msg != "" {
			http.Error(w, msg, http.StatusBadRequest)
			return
		}
		changes, err := s.SetBrands(r.Context(), tenant(r), brands)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, map[string]any{"changes": nonNil(changes)})
	}))
	return mux
}

var brandName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

func validate(brands []detect.Brand) string {
	if len(brands) > 500 {
		return "at most 500 brands"
	}
	seen := map[string]bool{}
	for _, b := range brands {
		if !brandName.MatchString(b.Name) || seen[b.Name] {
			return "brand names must be unique lowercase labels like \"paypal\""
		}
		seen[b.Name] = true
		for _, d := range b.Domains {
			if _, err := detect.Parse(d); err != nil {
				return "invalid official domain " + strconv.Quote(d)
			}
		}
	}
	return ""
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	slog.Error("request failed", "err", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}
