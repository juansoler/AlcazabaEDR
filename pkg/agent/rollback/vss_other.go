//go:build !windows

package rollback

func shadowCopyAvailable() bool {
	return false
}
