package collectors

import (
	"sort"
	"testing"
)

func TestDiffPids(t *testing.T) {
	tests := []struct {
		name        string
		lastPids    map[int]bool
		currentPids map[int]bool
		wantNew     []int
		wantExited  []int
	}{
		{
			name:        "new process detected",
			lastPids:    map[int]bool{123: true},
			currentPids: map[int]bool{123: true, 456: true},
			wantNew:     []int{456},
			wantExited:  nil,
		},
		{
			name:        "process exited",
			lastPids:    map[int]bool{123: true, 456: true},
			currentPids: map[int]bool{123: true},
			wantNew:     nil,
			wantExited:  []int{456},
		},
		{
			name:        "no changes",
			lastPids:    map[int]bool{123: true, 456: true},
			currentPids: map[int]bool{123: true, 456: true},
			wantNew:     nil,
			wantExited:  nil,
		},
		{
			name:        "first run all new",
			lastPids:    map[int]bool{},
			currentPids: map[int]bool{1: true, 2: true, 3: true},
			wantNew:     []int{1, 2, 3},
			wantExited:  nil,
		},
		{
			name:        "both new and exited",
			lastPids:    map[int]bool{100: true, 200: true},
			currentPids: map[int]bool{200: true, 300: true},
			wantNew:     []int{300},
			wantExited:  []int{100},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotNew, gotExited := diffPids(tt.lastPids, tt.currentPids)

			sort.Ints(gotNew)
			sort.Ints(gotExited)
			sort.Ints(tt.wantNew)
			sort.Ints(tt.wantExited)

			if !intSlicesEqual(gotNew, tt.wantNew) {
				t.Errorf("newPids = %v, want %v", gotNew, tt.wantNew)
			}
			if !intSlicesEqual(gotExited, tt.wantExited) {
				t.Errorf("exitedPids = %v, want %v", gotExited, tt.wantExited)
			}
		})
	}
}

func intSlicesEqual(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
