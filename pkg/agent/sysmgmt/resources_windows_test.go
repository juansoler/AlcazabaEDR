//go:build windows

package sysmgmt

import "testing"

func TestWindowsDiskIOHelpers(t *testing.T) {
	cases := []struct {
		name string
		idle float64
		want float64
	}{
		{"normal", 98.7, 1.3},
		{"idle zero", 0, 100},
		{"idle over 100", 105, 0},
		{"idle negative", -5, 100},
	}
	for _, tc := range cases {
		if got := computeDiskActivePercent(tc.idle); got != tc.want {
			t.Errorf("%s: computeDiskActivePercent(%v) = %v, want %v", tc.name, tc.idle, got, tc.want)
		}
	}

	if got := bytesPerSecToMBps(0); got != 0 {
		t.Errorf("bytesPerSecToMBps(0) = %v, want 0", got)
	}
	if got := bytesPerSecToMBps(-100); got != 0 {
		t.Errorf("bytesPerSecToMBps(-100) = %v, want 0", got)
	}
	if got := bytesPerSecToMBps(10.5 * 1024 * 1024); got != 10.5 {
		t.Errorf("bytesPerSecToMBps(10.5 MiB/s) = %v, want 10.5", got)
	}
}
