package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Hu78945/lookalike/api"
	"github.com/Hu78945/lookalike/detect"
	"github.com/Hu78945/lookalike/internal/pgtest"
	"github.com/Hu78945/lookalike/store"
)

var ctx = context.Background()

func do(t *testing.T, method, url, token, body string) (int, map[string]json.RawMessage) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]json.RawMessage
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

// TestCrossTenantMatrix asks for every tenant's verdicts with every token and
// checks that a tenant only ever reads its own.
func TestCrossTenantMatrix(t *testing.T) {
	admin, s := pgtest.New(t)
	brands := map[string][]string{"acme": {"paypal", "dropbox"}, "globex": {"netflix", "dropbox"}, "initech": {"coinbase"}}
	tokens := map[string]string{}
	for tenant, names := range brands {
		tok, err := store.CreateTenant(ctx, admin, tenant)
		if err != nil {
			t.Fatal(err)
		}
		tokens[tenant] = tok
		var b []detect.Brand
		for _, n := range names {
			b = append(b, detect.Brand{Name: n, Domains: []string{n + ".com"}})
		}
		if _, err := s.SetBrands(ctx, tenant, b); err != nil {
			t.Fatal(err)
		}
	}
	owners := map[string][]string{ // domain -> tenants that should see a verdict
		"paypa1.com": {"acme"}, "netfl1x.com": {"globex"}, "coinbase-login.com": {"initech"},
		"dropbx.com": {"acme", "globex"}, "bluegarden.net": nil,
	}
	var feed []string
	for d := range owners {
		feed = append(feed, d)
	}
	if _, err := s.Ingest(ctx, feed); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(api.Handler(s))
	defer srv.Close()

	var allowed, denied, unauth int
	for _, caller := range []string{"acme", "globex", "initech", "", "bogus"} {
		token := tokens[caller]
		if caller == "bogus" {
			token = strings.Repeat("0", 64)
		}
		for domain, own := range owners {
			// The tenant query parameter is a spoof attempt; nothing reads it.
			code, body := do(t, "GET", srv.URL+"/v1/verdicts/"+domain+"?tenant=acme", token, "")
			switch {
			case token == "" || caller == "bogus":
				if code != 401 {
					t.Errorf("%q -> %s: %d, want 401", caller, domain, code)
				}
				unauth++
			case slices.Contains(own, caller):
				var v []store.Verdict
				json.Unmarshal(body["verdicts"], &v)
				if code != 200 || len(v) == 0 {
					t.Errorf("%s -> own %s: %d", caller, domain, code)
				}
				for _, x := range v {
					if !slices.Contains(brands[caller], x.Brand) {
						t.Errorf("LEAK: %s read %s verdict for brand %s", caller, domain, x.Brand)
					}
				}
				allowed++
			default:
				if code != 404 {
					t.Errorf("LEAK: %s -> %s: %d, want 404", caller, domain, code)
				}
				denied++
			}
		}
		if token == "" || caller == "bogus" {
			continue
		}
		code, body := do(t, "GET", srv.URL+"/v1/verdicts?limit=1000", token, "")
		var v []store.Verdict
		json.Unmarshal(body["verdicts"], &v)
		var want int
		admin.QueryRow(ctx, "SELECT count(*) FROM verdicts WHERE tenant_id = $1", caller).Scan(&want)
		if code != 200 || len(v) != want {
			t.Errorf("%s list: %d, %d rows, owns %d", caller, code, len(v), want)
		}
		for _, x := range v {
			if !slices.Contains(brands[caller], x.Brand) {
				t.Errorf("LEAK: %s list contains %s/%s", caller, x.Domain, x.Brand)
			}
		}
	}
	t.Logf("cross-tenant matrix: %d requests (5 callers x %d domains): %d own reads allowed, %d foreign reads denied (404), %d unauthenticated (401)",
		allowed+denied+unauth, len(owners), allowed, denied, unauth)
}

func TestPutBrands(t *testing.T) {
	admin, s := pgtest.New(t)
	tok, _ := store.CreateTenant(ctx, admin, "acme")
	srv := httptest.NewServer(api.Handler(s))
	defer srv.Close()
	if _, err := s.Ingest(ctx, []string{"paypa1.com", "paypal-login.net", "netfl1x.com"}); err != nil {
		t.Fatal(err)
	}
	code, body := do(t, "PUT", srv.URL+"/v1/brands", tok, `[{"name":"paypal","domains":["paypal.com"]}]`)
	var ch []store.Change
	json.Unmarshal(body["changes"], &ch)
	if code != 200 || len(ch) != 2 {
		t.Fatalf("%d %+v", code, ch)
	}
	code, body = do(t, "PUT", srv.URL+"/v1/brands", tok, `[{"name":"paypal","domains":["paypal.com"]}]`)
	if code != 200 || string(body["changes"]) != "[]" {
		t.Fatalf("same list again: %d %s", code, body["changes"])
	}
	for _, bad := range []string{`{}`, `[{"name":"Pay Pal"}]`, `[{"name":"x1","domains":["not a domain"]}]`} {
		if code, _ := do(t, "PUT", srv.URL+"/v1/brands", tok, bad); code != 400 {
			t.Errorf("%s: %d, want 400", bad, code)
		}
	}
}
