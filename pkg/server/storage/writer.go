package storage

import (
	"context"
	"log"
	"sync/atomic"
	"time"

	pb "sentinel/pkg/common"
)

const (
	// maxEventBatch is the number of events written in one INSERT.
	maxEventBatch = 500
	// flushInterval bounds how long an event waits in memory.
	flushInterval = time.Second
	// writeTimeout is the budget of one batch INSERT.
	writeTimeout = 10 * time.Second
)

// EventWriter decouples the gRPC stream from ClickHouse. Agents push events
// into a bounded queue; a single goroutine writes them in batches. If
// ClickHouse cannot keep up, events are dropped and counted instead of
// blocking every agent stream.
type EventWriter struct {
	client  *ClickHouseClient
	events  chan *pb.Event
	done    chan struct{}
	dropped atomic.Int64
	written atomic.Int64
	failed  atomic.Int64
}

func NewEventWriter(client *ClickHouseClient) *EventWriter {
	return &EventWriter{
		client: client,
		events: make(chan *pb.Event, 50_000),
		done:   make(chan struct{}),
	}
}

// Done is closed once Run has flushed the queue and returned.
func (w *EventWriter) Done() <-chan struct{} { return w.done }

// Submit queues an event. It never blocks.
func (w *EventWriter) Submit(event *pb.Event) {
	select {
	case w.events <- event:
	default:
		if n := w.dropped.Add(1); n == 1 || n%10_000 == 0 {
			log.Printf("event writer: queue full, %d events dropped so far", n)
		}
	}
}

// StoreEvent hands the event to the batch writer. The INSERT itself happens
// in Run; a full queue drops the event and counts it (see Stats) instead of
// blocking the stream that delivered it.
func (w *EventWriter) StoreEvent(_ context.Context, event *pb.Event) error {
	w.Submit(event)
	return nil
}

// Run writes the queue in batches until the context is cancelled, then
// flushes what is left.
func (w *EventWriter) Run(ctx context.Context) {
	defer close(w.done)
	batch := make([]*pb.Event, 0, maxEventBatch)
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	flush := func() {
		if len(batch) == 0 {
			return
		}
		writeCtx, cancel := context.WithTimeout(context.Background(), writeTimeout)
		err := w.client.StoreEvents(writeCtx, batch)
		cancel()
		if err != nil {
			w.failed.Add(int64(len(batch)))
			log.Printf("event writer: %v", err)
		} else {
			w.written.Add(int64(len(batch)))
		}
		batch = batch[:0]
	}

	for {
		select {
		case <-ctx.Done():
			// Drain what is already queued before returning.
			for {
				select {
				case event := <-w.events:
					batch = append(batch, event)
					if len(batch) >= maxEventBatch {
						flush()
					}
				default:
					flush()
					return
				}
			}
		case event := <-w.events:
			batch = append(batch, event)
			if len(batch) >= maxEventBatch {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

// Stats reports the counters of the writer.
func (w *EventWriter) Stats() map[string]int64 {
	return map[string]int64{
		"written": w.written.Load(),
		"failed":  w.failed.Load(),
		"dropped": w.dropped.Load(),
		"queued":  int64(len(w.events)),
	}
}
