package main

import (
	"context"
	"io"
	"sync"

	"google.golang.org/grpc/metadata"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/detection"
)

// memoryAlertSink is a detection.AlertSink that keeps the alerts in memory.
type memoryAlertSink struct {
	mu     sync.Mutex
	alerts []*detection.Alert
	err    error
}

func (s *memoryAlertSink) PersistAlert(_ context.Context, alert *detection.Alert) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	copied := *alert
	s.alerts = append(s.alerts, &copied)
	return nil
}

func (s *memoryAlertSink) stored() []*detection.Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*detection.Alert, len(s.alerts))
	copy(out, s.alerts)
	return out
}

// memoryEventSink is an ingest.EventSink that keeps the events in memory.
type memoryEventSink struct {
	mu     sync.Mutex
	events []*pb.Event
}

func (s *memoryEventSink) StoreEvent(_ context.Context, event *pb.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, event)
	return nil
}

func (s *memoryEventSink) stored() []*pb.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*pb.Event, len(s.events))
	copy(out, s.events)
	return out
}

// fakeStream implements pb.AgentService_StreamServer over a fixed list of
// events, ending with io.EOF like a real stream does.
type fakeStream struct {
	ctx    context.Context
	events []*pb.Event
	pos    int
	sent   []*pb.Action
}

func (f *fakeStream) Recv() (*pb.Event, error) {
	if f.pos >= len(f.events) {
		return nil, io.EOF
	}
	event := f.events[f.pos]
	f.pos++
	return event, nil
}

func (f *fakeStream) Send(action *pb.Action) error {
	f.sent = append(f.sent, action)
	return nil
}

func (f *fakeStream) Context() context.Context {
	if f.ctx != nil {
		return f.ctx
	}
	return context.Background()
}

func (f *fakeStream) SetHeader(metadata.MD) error  { return nil }
func (f *fakeStream) SendHeader(metadata.MD) error { return nil }
func (f *fakeStream) SetTrailer(metadata.MD)       {}
func (f *fakeStream) SendMsg(interface{}) error    { return nil }
func (f *fakeStream) RecvMsg(interface{}) error    { return nil }

// fakeSendEventsStream implements pb.AgentService_SendEventsServer.
type fakeSendEventsStream struct {
	ctx      context.Context
	events   []*pb.Event
	pos      int
	received int32
}

func (f *fakeSendEventsStream) Recv() (*pb.Event, error) {
	if f.pos >= len(f.events) {
		return nil, io.EOF
	}
	event := f.events[f.pos]
	f.pos++
	return event, nil
}

func (f *fakeSendEventsStream) SendAndClose(response *pb.SendEventsResponse) error {
	f.received = response.EventsReceived
	return nil
}

func (f *fakeSendEventsStream) Context() context.Context {
	if f.ctx != nil {
		return f.ctx
	}
	return context.Background()
}

func (f *fakeSendEventsStream) SetHeader(metadata.MD) error  { return nil }
func (f *fakeSendEventsStream) SendHeader(metadata.MD) error { return nil }
func (f *fakeSendEventsStream) SetTrailer(metadata.MD)       {}
func (f *fakeSendEventsStream) SendMsg(interface{}) error    { return nil }
func (f *fakeSendEventsStream) RecvMsg(interface{}) error    { return nil }
