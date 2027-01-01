package cloud

import (
	"testing"
	"time"
)

func TestCloudXDR_AWSAndK8sDetections(t *testing.T) {
	eng := NewEngine()
	now := time.Now().UTC()

	// AWS StopLogging
	hits := eng.Ingest(CloudEvent{Provider: "aws", EventName: "StopLogging", Actor: "attacker", Resource: "prod-trail", Timestamp: now})
	if len(hits) != 1 || hits[0].RuleID != "cloud/aws_trail_tamper" {
		t.Fatalf("expected aws_trail_tamper, got %+v", hits)
	}

	// AWS Root Login without MFA
	hits = eng.Ingest(CloudEvent{Provider: "aws", EventName: "ConsoleLogin", Actor: "root", MFAUsed: false, SourceIP: "198.51.100.1", Timestamp: now})
	if len(hits) != 1 || hits[0].RuleID != "cloud/aws_root_no_mfa" {
		t.Fatalf("expected aws_root_no_mfa, got %+v", hits)
	}

	// K8s Privileged pod
	hits = eng.Ingest(CloudEvent{Provider: "k8s", EventName: "create", Actor: "dev", Resource: "debug-pod", Namespace: "prod", Privileged: true, Timestamp: now})
	if len(hits) != 1 || hits[0].RuleID != "k8s/privileged_pod" {
		t.Fatalf("expected k8s/privileged_pod, got %+v", hits)
	}

	// K8s Docker socket mount
	hits = eng.Ingest(CloudEvent{Provider: "k8s", EventName: "create", Actor: "dev", Resource: "sidecar", Namespace: "prod", HostPathMount: "/var/run/docker.sock", Timestamp: now})
	if len(hits) != 1 || hits[0].RuleID != "k8s/sensitive_hostpath" {
		t.Fatalf("expected k8s/sensitive_hostpath, got %+v", hits)
	}

	// Benign AWS read -> 0 FP
	clean := eng.Ingest(CloudEvent{Provider: "aws", EventName: "DescribeInstances", Actor: "ci-bot", Resource: "*", Timestamp: now})
	if len(clean) != 0 {
		t.Fatalf("unexpected FP on benign AWS event: %+v", clean)
	}
}
