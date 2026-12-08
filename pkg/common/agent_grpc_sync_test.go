package common

import (
	"testing"
)

// The generated message file and the generated gRPC file must describe the
// same service. They drifted once: an RPC was added to agent_grpc.pb.go by
// hand and agent.pb.go was not regenerated, so the calls worked while the
// embedded descriptor, and with it gRPC reflection, did not know the method.
func TestAgentServiceDescriptorMatchesHandlers(t *testing.T) {
	file := (&Event{}).ProtoReflect().Descriptor().ParentFile()
	if file == nil {
		t.Fatal("the agent protocol has no file descriptor")
	}
	service := file.Services().ByName("AgentService")
	if service == nil {
		t.Fatalf("AgentService is not declared in %s", file.Path())
	}

	declared := map[string]bool{}
	methods := service.Methods()
	for i := 0; i < methods.Len(); i++ {
		declared[string(methods.Get(i).Name())] = true
	}

	handled := map[string]bool{}
	for _, method := range AgentService_ServiceDesc.Methods {
		handled[method.MethodName] = true
	}
	for _, stream := range AgentService_ServiceDesc.Streams {
		handled[stream.StreamName] = true
	}

	for name := range declared {
		if !handled[name] {
			t.Errorf("method %s is in the descriptor but has no gRPC handler", name)
		}
	}
	for name := range handled {
		if !declared[name] {
			t.Errorf("handler %s is registered but the descriptor does not declare it: run `make generate-proto`", name)
		}
	}
}
