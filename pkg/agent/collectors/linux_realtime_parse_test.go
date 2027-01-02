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

func TestIsContainerCgroup(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    bool
	}{
		{"proxmox lxc nested docker", "0::/lxc.payload.110/ns/system.slice/docker-abc123def456.scope", true},
		{"proxmox lxc direct", "0::/lxc/110/system.slice/ssh.service", true},
		{"pve container marker", "0::/pve-container/101", true},
		{"machine slice", "0::/machine.slice/libpod-123456.scope", true},
		{"host ssh service", "0::/system.slice/ssh.service", false},
		{"host user slice", "0::/user.slice/user-1000.slice/session-1.scope", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsContainerCgroup(tt.content); got != tt.want {
				t.Fatalf("IsContainerCgroup(%q) = %v, want %v", tt.content, got, tt.want)
			}
		})
	}
}

func TestProcessData_IsContainerPropagation(t *testing.T) {
	byPID := map[uint32]ProcessEntry{
		100: {ProcessID: 100, Name: "containerd-shim", CreateTime: 1000, IsContainer: true},
		200: {ProcessID: 200, Name: "recycled-parent", CreateTime: 5000, IsContainer: true},
	}

	// Direct flag preserved.
	direct := newProcessData(ProcessEntry{ProcessID: 10, Name: "watchtower", IsContainer: true}, nil, false)
	if !direct.IsContainer {
		t.Fatalf("expected direct IsContainer=true preserved")
	}

	// Inherited from older container parent.
	inherited := newProcessData(ProcessEntry{ProcessID: 101, ParentProcessID: 100, CreateTime: 1005, Name: "watchtower"}, byPID, false)
	if !inherited.IsContainer {
		t.Fatalf("expected IsContainer inherited from older container parent")
	}

	// Not inherited when candidate parent is younger (PID recycled).
	recycled := newProcessData(ProcessEntry{ProcessID: 201, ParentProcessID: 200, CreateTime: 2000, Name: "hostproc"}, byPID, false)
	if recycled.IsContainer {
		t.Fatalf("expected IsContainer NOT inherited from younger recycled parent PID")
	}
}
