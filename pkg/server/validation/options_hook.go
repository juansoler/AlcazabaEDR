package validation

import (
	"log"

	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/ingest"
	"sentinel/pkg/server/pipeline"
	"sentinel/pkg/server/response"
)

func buildIngestOptions(
	pipe *pipeline.Pipeline,
	seq *pipeline.SequenceCorrelator,
	ueba *pipeline.UEBAEngine,
	rm *response.ResponseManager,
	agentOS string,
) ingest.Options {
	var excludeFn func(alert detection.Alert, ev *pipeline.NormalizedEvent) bool
	if rm != nil {
		excludeFn = func(alert detection.Alert, ev *pipeline.NormalizedEvent) bool {
			ctx := buildAllowContext(alert, ev)
			ok, _ := rm.ShouldSuppressAlert(alert.RuleID, alert.Severity, ctx)
			return ok
		}
	}
	return ingest.Options{
		AgentOS:            func(string) string { return agentOS },
		SeverityFor:        pipe.SeverityFor,
		SequenceCorrelator: seq,
		UEBA:               ueba,
		ShouldExclude:      excludeFn,
		Logf:               func(string, ...interface{}) { _ = log.Prefix() },
	}
}

func buildAllowContext(alert detection.Alert, ev *pipeline.NormalizedEvent) response.AllowContext {
	ctx := response.AllowContext{
		HostID: alert.HostID,
		RuleID: alert.RuleID,
	}
	if ev != nil {
		if ev.HostID != "" {
			ctx.HostID = ev.HostID
		}
		if ev.Process != nil {
			ctx.ProcessName = ev.Process.Name
			ctx.ProcessPath = ev.Process.Path
			ctx.SHA256 = ev.Process.Hash
			ctx.CommandLine = ev.Process.CommandLine
			ctx.User = ev.Process.User
		}
		if ev.Network != nil {
			if ctx.ProcessName == "" {
				ctx.ProcessName = ev.Network.ProcessName
			}
			ctx.RemoteIP = ev.Network.DstIP
		}
		if ev.Hash != nil {
			ctx.FilePath = ev.Hash.FilePath
			if ctx.SHA256 == "" {
				ctx.SHA256 = ev.Hash.SHA256
			}
			if ctx.ProcessName == "" {
				ctx.ProcessName = ev.Hash.ProcessName
			}
		}
	}
	return ctx
}
