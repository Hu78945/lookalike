// Package feed delivers batches of newly registered domains from a line
// stream (file or stdin) or a Kafka topic to an ingest function.
package feed

import (
	"bufio"
	"context"
	"io"

	"github.com/twmb/franz-go/pkg/kgo"
)

// Ingest consumes one batch. It must be idempotent: Kafka delivers at least once.
type Ingest func(ctx context.Context, domains []string) error

// Lines reads one domain per line and calls ingest every batch lines.
func Lines(ctx context.Context, r io.Reader, batch int, ingest Ingest) error {
	sc := bufio.NewScanner(r)
	var buf []string
	for sc.Scan() {
		if line := sc.Text(); line != "" && line[0] != '#' {
			buf = append(buf, line)
		}
		if len(buf) == batch {
			if err := ingest(ctx, buf); err != nil {
				return err
			}
			buf = buf[:0]
		}
	}
	if len(buf) > 0 {
		if err := ingest(ctx, buf); err != nil {
			return err
		}
	}
	return sc.Err()
}

// Kafka consumes topic as group, one record value per domain. Offsets are
// committed only after a batch is ingested, so a crash re-delivers the batch
// (at-least-once) and the store's idempotent ingest absorbs the duplicates.
// It returns when ctx is cancelled.
func Kafka(ctx context.Context, brokers []string, topic, group string, ingest Ingest) error {
	cl, err := kgo.NewClient(
		kgo.SeedBrokers(brokers...),
		kgo.ConsumerGroup(group),
		kgo.ConsumeTopics(topic),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		kgo.DisableAutoCommit(),
	)
	if err != nil {
		return err
	}
	defer cl.Close()
	for {
		fetches := cl.PollRecords(ctx, 1000)
		if ctx.Err() != nil {
			return nil
		}
		if err := fetches.Err(); err != nil {
			return err
		}
		var batch []string
		fetches.EachRecord(func(r *kgo.Record) { batch = append(batch, string(r.Value)) })
		if len(batch) == 0 {
			continue
		}
		if err := ingest(ctx, batch); err != nil {
			return err
		}
		if err := cl.CommitUncommittedOffsets(ctx); err != nil {
			return err
		}
	}
}
