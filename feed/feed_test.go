package feed_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Hu78945/lookalike/detect"
	"github.com/Hu78945/lookalike/feed"
	"github.com/Hu78945/lookalike/internal/pgtest"
	"github.com/Hu78945/lookalike/store"
	"github.com/twmb/franz-go/pkg/kgo"
)

func TestLines(t *testing.T) {
	var got [][]string
	in := "a.com\n\n# comment\nb.com\nc.com\nd.com\ne.com\n"
	err := feed.Lines(context.Background(), strings.NewReader(in), 2, func(_ context.Context, d []string) error {
		got = append(got, append([]string(nil), d...))
		return nil
	})
	if err != nil || fmt.Sprint(got) != "[[a.com b.com] [c.com d.com] [e.com]]" {
		t.Fatalf("%v %v", got, err)
	}
}

// TestKafkaRedelivery produces every domain three times, crashes the first
// consumer after it ingests but before it commits, and checks that the
// restarted consumer's redelivery leaves exactly one verdict per match.
func TestKafkaRedelivery(t *testing.T) {
	brokers := os.Getenv("KAFKA_BROKERS")
	if brokers == "" {
		t.Skip("KAFKA_BROKERS not set")
	}
	admin, s := pgtest.New(t)
	ctx := context.Background()
	store.CreateTenant(ctx, admin, "acme")
	s.SetBrands(ctx, "acme", []detect.Brand{{Name: "paypal", Domains: []string{"paypal.com"}}})

	topic := fmt.Sprintf("new-domains-%d", rand.Uint32())
	domains := []string{"paypa1.com", "paypal-login.net", "xn--pypal-4ve.com", "paypal.xyz", "bluegarden.net", "paypal.com"}
	cl, err := kgo.NewClient(kgo.SeedBrokers(brokers), kgo.DefaultProduceTopic(topic), kgo.AllowAutoTopicCreation())
	if err != nil {
		t.Fatal(err)
	}
	var recs []*kgo.Record
	for range 3 {
		for _, d := range domains {
			recs = append(recs, &kgo.Record{Value: []byte(d)})
		}
	}
	if err := cl.ProduceSync(ctx, recs...).FirstErr(); err != nil {
		t.Fatal(err)
	}
	cl.Close()

	crash := errors.New("crash before commit")
	err = feed.Kafka(ctx, []string{brokers}, topic, "g", func(ctx context.Context, d []string) error {
		if _, err := s.Ingest(ctx, d); err != nil {
			return err
		}
		return crash
	})
	if !errors.Is(err, crash) {
		t.Fatalf("first consumer: %v", err)
	}

	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	seen := 0
	err = feed.Kafka(cctx, []string{brokers}, topic, "g", func(ctx context.Context, d []string) error {
		seen += len(d)
		_, err := s.Ingest(ctx, d)
		if seen >= len(recs) {
			cancel()
		}
		return err
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	var verdicts int
	admin.QueryRow(ctx, "SELECT count(*) FROM verdicts").Scan(&verdicts)
	t.Logf("%d records (%d domains x 3), consumer crashed before commit, restart re-read %d records: %d verdicts", len(recs), len(domains), seen, verdicts)
	if seen != len(recs) || verdicts != 4 {
		t.Fatalf("seen %d of %d, %d verdicts, want 4", seen, len(recs), verdicts)
	}
}
