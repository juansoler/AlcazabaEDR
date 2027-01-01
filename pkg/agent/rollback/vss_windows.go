//go:build windows

package rollback

import "os/exec"

func shadowCopyAvailable() bool {
	return exec.Command("vssadmin", "list", "shadows").Run() == nil
}
