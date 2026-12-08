package main

import (
	"context"
	"fmt"
	"log"
	"sync/atomic"
	"time"

	"sentinel/pkg/agent/collectors"
	pb "sentinel/pkg/common"
)

var eventSequence atomic.Uint64

// eventID returns a unique event identifier. The nanosecond timestamp plus a
// per-process sequence is unique within an agent, and the agent ID in the
// event makes it unique across the fleet.
func eventID(kind string) string {
	return fmt.Sprintf("%s-%d-%d", kind, time.Now().UnixNano(), eventSequence.Add(1))
}

// buildEvent converts an item produced by a collector into the wire format.
// It returns false for anything the agent does not know how to report.
func buildEvent(hostID string, item interface{}) (*pb.Event, bool) {
	now := time.Now().Unix()

	switch d := item.(type) {
	case *collectors.ProcessData:
		return &pb.Event{
			EventId:   eventID("proc"),
			HostId:    hostID,
			EventType: pb.EventType_EVENT_TYPE_PROCESS,
			Timestamp: now,
			EventData: &pb.Event_Process{Process: &pb.ProcessEvent{
				Pid:         int32(d.ID),
				Name:        d.Name,
				Path:        d.Path,
				CommandLine: d.CommandLine,
				ParentName:  d.ParentName,
				ParentPath:  d.ParentPath,
				ParentPid:   int32(d.ParentID),
				User:        d.Username,
				Timestamp:   now,
				Hash:        d.Hash,
				SessionId:   int32(d.SessionID),
			}},
		}, true

	case *collectors.NetworkData:
		// The image path is preferred over the bare executable name: it is
		// what detection rules match on, and the name is part of it.
		process := d.ProcessPath
		if process == "" {
			process = d.ProcessName
		}
		return &pb.Event{
			EventId:   eventID("net"),
			HostId:    hostID,
			EventType: pb.EventType_EVENT_TYPE_NETWORK,
			Timestamp: now,
			EventData: &pb.Event_Network{Network: &pb.NetworkEvent{
				Protocol:      d.Protocol,
				LocalAddress:  d.LocalAddress,
				LocalPort:     int32(d.LocalPort),
				RemoteAddress: d.RemoteAddress,
				RemotePort:    int32(d.RemotePort),
				State:         d.State,
				Pid:           int32(d.PID),
				ProcessName:   process,
				Timestamp:     now,
			}},
		}, true
	case *collectors.HashData:
		return &pb.Event{
			EventId:   eventID("hash"),
			HostId:    hostID,
			EventType: pb.EventType_EVENT_TYPE_HASH,
			Timestamp: now,
			EventData: &pb.Event_Hash{Hash: &pb.HashEvent{
				FilePath:  d.FilePath,
				Sha256:    d.SHA256,
				FileSize:  d.FileSize,
				Timestamp: d.Timestamp,
			}},
		}, true
	}

	return nil, false
}

// runCollectors feeds the event buffer for the whole life of the agent.
// Collectors keep running while the server is unreachable, so nothing that
// happens on the endpoint is missed during an outage.
func runCollectors(ctx context.Context, hostID string, buffer chan *pb.Event) {
	items := make(chan interface{}, 1024)

	processes := collectors.NewProcessCollector()
	connections := collectors.NewNetworkCollector()
	connections.SetProcessLookup(processes)
	files := collectors.NewFileWatcher()

	go processes.Start(ctx, items)
	go connections.Start(ctx, items)
	go files.Start(ctx, items)

	pumpEvents(ctx, items, hostID, buffer)
}

// pumpEvents converts what the collectors produce into events and queues
// them. When the buffer is full - the server is unreachable and the backlog
// has reached its limit - the oldest event is discarded to keep memory
// bounded, and the loss is logged.
func pumpEvents(ctx context.Context, items <-chan interface{}, hostID string, buffer chan *pb.Event) {
	var dropped int64
	for {
		select {
		case <-ctx.Done():
			return
		case item, ok := <-items:
			if !ok {
				return
			}
			event, ok := buildEvent(hostID, item)
			if !ok {
				continue
			}
			select {
			case buffer <- event:
			default:
				// This goroutine is the only producer, so after making room
				// the send below cannot block.
				select {
				case <-buffer:
				default:
				}
				buffer <- event
				dropped++
				if dropped == 1 || dropped%500 == 0 {
					log.Printf("event buffer full: %d events dropped so far (is the server reachable?)", dropped)
				}
			}
		}
	}
}
