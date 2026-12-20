# lookalike

[![CI](https://github.com/Hu78945/lookalike/actions/workflows/ci.yml/badge.svg)](https://github.com/Hu78945/lookalike/actions/workflows/ci.yml)

A Go service that watches a feed of newly registered domains and flags the ones imitating its customers' brands: `pаypal.com` with a Cyrillic `а`, `paypa1.com`, `secure-paypal-login.com`, `paypal.xyz`. Each verdict comes with evidence an analyst can check, is stored per customer in PostgreSQL behind row-level security, and is served from a small HTTP API.

- **Detection** (`detect/`): Damerau-Levenshtein distance (optimal string alignment), homoglyph skeletons (IDN/punycode decoded, Cyrillic/Greek/accented lookalikes, ASCII tricks like `0`/`o`, `1`/`l`, `rn`/`m`), brand + phishing-keyword combos, TLD swaps, and brand-as-token. Registrable domains come from the public suffix list, so `login.paypal.co.uk` is judged as `paypal.co.uk`.
- **Ingest** (`feed/`, `store/`): domains from a file, stdin or a Kafka topic. Kafka offsets are committed only after a batch is stored. Ingest is idempotent: the `(tenant, domain, brand)` primary key and `ON CONFLICT DO NOTHING` mean a redelivered batch adds zero rows.
- **Tenancy**: every tenant-scoped query runs as an unprivileged role in a transaction with `app.tenant` set. Postgres RLS policies (`FORCE`d, with `WITH CHECK`) decide what a tenant can read or write. With no tenant set, it sees nothing.
- **Brand-list changes**: `PUT /v1/brands` replaces a tenant's list and re-checks every domain ever ingested in the same transaction. It returns only the verdicts that were added, updated or removed, because the upsert writes a row only when its score or evidence actually differs.

## Measured results

All numbers come from tests in this repo. They are printed with `-v` and rerun in CI.

| What | Result | Where |
|---|---|---|
| Precision / recall, labelled set of 4,254 domains | **precision 0.977, recall 0.887** (TP 911, FP 21, FN 116, TN 3,206) | `detect` `TestLabelledSet` |
| Recall without the `out_of_model` category | 911 / 970 = 0.939 | same |
| Cross-tenant read matrix (3 tenants + anonymous + bogus token, 5 domains) | 25 requests: 5 own reads allowed, 10 foreign reads 404, 10 unauthenticated 401, **0 leaks**; list endpoint returns exactly each tenant's own row count | `api` `TestCrossTenantMatrix` |
| RLS at the SQL level | no tenant set: 0 rows; cross-tenant `INSERT` rejected by the policy; cross-tenant `DELETE` affects 0 rows | `store` `TestRowLevelSecurity` |
| Duplicate delivery | 4,754-line batch (500 duplicated in-batch) gives 155 verdicts; **8 concurrent full redeliveries add 0**, still 155 rows | `store` `TestDuplicateDelivery` |
| Kafka redelivery | 18 records (6 domains × 3); the consumer crashes after storing a batch but before committing; on restart it re-reads all 18 and ends with exactly 4 verdicts (Kafka service container in CI) | `feed` `TestKafkaRedelivery` |
| Re-check emits only changes (4,254 domains) | same brand list: **0 changes**; +`dropbox`: 37 `added`, all dropbox; `paypal.xyz` declared official: exactly 1 `removed`; −`dropbox`: 37 `removed`; the other tenant's rows untouched | `store` `TestRecheckEmitsOnlyChanges` |

### Precision/recall by category

| Category | Flagged |
|---|---|
| homoglyph_idn (punycode, Cyrillic/Greek swaps) | 75 / 75 |
| homoglyph_ascii (`0`/`o`, `1`/`l`, `rn`/`m`, ...) | 65 / 65 |
| keyword_combo (`paypal-login`, `secure-netflix-help`) | 195 / 198 |
| tld_swap (`paypal.xyz`) | 96 / 97 |
| typo_substitute / insert / delete / transpose | 118/123, 119/124, 116/121, 95/98 |
| typo_double (2 edits) | 32 / 69 (only brands of 8+ letters get a 2-edit allowance) |
| out_of_model (abbreviations like `bofa-login`, brand in a subdomain like `paypal.com.verify-x.net`, `paypalgarden`) | **0 / 57** |
| benign_random (word-pair domains) | 0 / 3,173 flagged |
| benign_hard (real words near a brand) | **21 / 54 flagged** (false positives) |

The 21 false positives are what you'd expect from string similarity alone: `stream.com` and `steak.com` against `steam`, `apples.com` against `apple`, `goggle.com` against `google`, `adore.com` against `adobe`, `chaser.org` against `chase`, `whatsup.com` against `whatsapp`.

**How the set was built, and why these numbers are optimistic.** `cmd/genlabels` writes it deterministically, and CI checks that the committed file matches. Positives are synthetic variants of 25 well-known brands, made with the same mutation families the detector models, so recall on them mostly confirms that the implementation does what it says. The `out_of_model` category is there to show what it misses. Negatives are 3,173 word-pair domains, which are easy, plus 54 hand-picked hard negatives. None of this is a real registration feed. In a real feed lookalikes are a tiny fraction of daily registrations, so precision at that base rate would be well below 0.977.

### Throughput and latency

Local benchmark (`bench/`): Apple M3 Pro (11 cores, 18 GB), macOS, Go 1.27.1, Postgres 16.14 (Homebrew) on the same machine, default settings. 200,000 domains (the labelled set plus random word-pair domains), 5 tenants × 25 brands, batches of 1,000, one ingest goroutine. The API was called over loopback by 16 concurrent clients, 20,000 requests per endpoint, with tokens rotating across tenants.

| Measurement | Result |
|---|---|
| Detection only, no DB (25 brands) | 258,408 domains/s (6.5 M domain × brand checks/s) |
| Ingest into Postgres (5 tenants scored per domain) | **31,402 domains/s** (200k in 6.4 s, 4,660 verdicts) |
| Full redelivery of the same 200k | 32,641 domains/s, 0 new verdicts |
| Re-check one tenant over all 200k domains, nothing changed | 780 ms, 0 changes |
| `GET /v1/verdicts/{domain}` | **p50 0.95 ms, p95 1.41 ms**, p99 1.87 ms, 15,744 req/s |
| `GET /v1/verdicts?limit=100` | p50 4.44 ms, p95 5.79 ms, p99 7.11 ms, 3,503 req/s |

In the first version, ingest ran at 7,289 domains/s and pure detection at 48,212 domains/s. The hot path recomputed each candidate's skeleton once per brand. Computing it once per domain, and skipping the edit-distance matrix when the length difference already exceeds 2, made detection 5.4× faster and ingest 4.3× faster, with identical precision and recall.

```bash
BENCH=1 TEST_DATABASE_URL=postgres://... go test ./bench -run Bench -v -timeout 30m
```

## Example verdict

```bash
$ curl -s localhost:8080/v1/verdicts/xn--pypal-4ve.com -H "Authorization: Bearer $TOKEN"
{
  "domain": "xn--pypal-4ve.com",
  "unicode": "pаypal.com",
  "verdicts": [{
    "domain": "xn--pypal-4ve.com", "brand": "paypal", "score": 0.95,
    "evidence": [{"signal": "homoglyph", "score": 0.95,
      "detail": "\"pаypal\" uses non-Latin lookalike characters; skeleton \"paypal\" equals brand \"paypal\""}],
    "checked_at": "2026-12-20T04:40:31.67643-05:00"
  }]
}
```

A domain that belongs to another tenant, or that is clean, gets the same `404`, so the response doesn't reveal whether some other customer has a verdict for it.

## Run it

```bash
docker compose up -d        # Postgres 16 + Kafka (KRaft)
export ADMIN_DATABASE_URL='postgres://postgres:postgres@localhost:5432/postgres?sslmode=disable'
export DATABASE_URL='postgres://lookalike_app:lookalike@localhost:5432/postgres?sslmode=disable'

go run ./cmd/lookalike migrate              # schema, RLS policies, lookalike_app role (APP_PASSWORD, default "lookalike")
TOKEN=$(go run ./cmd/lookalike tenant acme) # prints the bearer token; only its SHA-256 is stored
go run ./cmd/lookalike serve &              # :8080

curl -X PUT localhost:8080/v1/brands -H "Authorization: Bearer $TOKEN" \
  -d '[{"name":"paypal","domains":["paypal.com","paypal.me"]}]'

printf 'xn--pypal-4ve.com\nsecure-paypal-login.com\n' | go run ./cmd/lookalike ingest   # or: ingest file.txt
go run ./cmd/lookalike consume              # from Kafka: KAFKA_BROKERS, KAFKA_TOPIC=new-domains, KAFKA_GROUP
go run ./cmd/lookalike recheck acme         # changed verdicts as JSON lines

curl localhost:8080/v1/verdicts -H "Authorization: Bearer $TOKEN"
```

Tests: `go test ./...` runs the unit tests. Set `TEST_DATABASE_URL` (a Postgres admin login; each test creates and drops its own database) and `KAFKA_BROKERS` to run the integration tests too. CI provides both as service containers, runs `go vet`, `staticcheck`, `go test -race`, and fails if any integration test was skipped.

## Layout

```
detect/          scoring + evidence, labelled set and precision/recall test
store/           schema.sql (RLS), idempotent ingest, re-check, queries
api/             net/http evidence API (Go 1.22+ ServeMux patterns)
feed/            line and Kafka feeds (franz-go, commit after ingest)
cmd/lookalike    CLI: migrate | tenant | ingest | consume | recheck | serve
cmd/genlabels    regenerates detect/testdata/labelled.tsv
bench/           throughput and latency benchmark (BENCH=1)
```

## Limitations

- **The evaluation is synthetic.** See above. The numbers show the signals work on the cases they model. They are not a detection rate on real registrations, and the precision would drop at a real-world base rate.
- **String similarity only.** No WHOIS/registrar age, DNS, MX, TLS certificate, hosting, page-content or screenshot signals. Those are what separate `stream.com` from a phishing domain, and the 21 hard-negative false positives show the gap.
- **Not modelled:** abbreviations (`bofa`, `amex`), a brand placed in a subdomain of an unrelated registrable domain, a brand glued to non-keyword words (`paypalgarden`), and 2-edit typos on brands shorter than 8 letters.
- **The confusables table is a hand-picked subset** of Unicode's `confusables.txt` (Cyrillic, Greek, some Latin). Other scripts and whole-script confusables are missed.
- **Scaling:** each batch reloads every tenant's brands and scores domains against every tenant in sequence. Re-check loads the whole `domains` table into memory. Both are fine at 200k domains (780 ms re-check) but would need a brand-version cache, an n-gram prefilter and paging at feed scale. These spots are marked with `ponytail:` comments.
- **Ingest after a brand change:** a redelivered domain keeps its existing verdict (`DO NOTHING`). Updating verdicts for a changed brand list is the re-check's job, and a per-tenant advisory lock serializes the two.
- **Graph analysis (Neo4j) is out of scope:** no clustering of lookalikes by registrant, nameserver or IP infrastructure. There's also no Redis cache, no alert delivery (webhook/email) for changed verdicts, and no per-tenant rate limiting. Tenant tokens are static bearer tokens without rotation.
- Benchmarks ran on a laptop with Postgres on the same machine and default settings, not on production infrastructure.

## License

MIT
