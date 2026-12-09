package collectors

import (
	"encoding/binary"
	"testing"
)

func TestParseProcConnectorExec(t *testing.T) {
	msg := make([]byte, minProcExecMsgLen)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
	binary.LittleEndian.PutUint32(msg[16:20], cnIdxProc)
	binary.LittleEndian.PutUint32(msg[20:24], cnValProc)
	binary.LittleEndian.PutUint32(msg[36:40], procEventExec)
	binary.LittleEndian.PutUint32(msg[52:56], 12345)
	binary.LittleEndian.PutUint32(msg[56:60], 12345)

	pid, tgid, ok := ParseProcConnectorExec(msg)
	if !ok || pid != 12345 || tgid != 12345 {
		t.Fatalf("ParseProcConnectorExec() = (%d, %d, %v), want (12345, 12345, true)", pid, tgid, ok)
	}

	// Non-exec event must return ok=false.
	binary.LittleEndian.PutUint32(msg[36:40], 0x00000001)
	if _, _, ok := ParseProcConnectorExec(msg); ok {
		t.Fatal("fork event should not be parsed as exec")
	}
}

func TestParseCgroupContainer(t *testing.T) {
	tests := []struct {
		name        string
		content     string
		wantRuntime string
		wantID      string
	}{
		{
			name:        "cgroup v2 containerd",
			content:     "0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-9f8e7d6c5b4a3210fedcba9876543210.scope",
			wantRuntime: "containerd",
			wantID:      "9f8e7d6c5b4a",
		},
		{
			name:        "cgroup v1 docker",
			content:     "12:pids:/docker/a1b2c3d4e5f600112233445566778899aabbccddeeff",
			wantRuntime: "docker",
			wantID:      "a1b2c3d4e5f6",
		},
		{
			name:        "host process",
			content:     "0::/user.slice/user-1000.slice/session-1.scope",
			wantRuntime: "",
			wantID:      "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rt, id := ParseCgroupContainer(tt.content)
			if rt != tt.wantRuntime || id != tt.wantID {
				t.Fatalf("ParseCgroupContainer() = (%q, %q), want (%q, %q)", rt, id, tt.wantRuntime, tt.wantID)
			}
		})
	}
}
