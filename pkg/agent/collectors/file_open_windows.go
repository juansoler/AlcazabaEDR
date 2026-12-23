//go:build windows

package collectors

import (
	"os"

	"golang.org/x/sys/windows"
)

// openReadShared opens a file for read-only inspection with full sharing
// (READ | WRITE | DELETE) so Windows never blocks an application (e.g. Git,
// editors, Office) from renaming, replacing, or deleting a file while the
// entropy monitor samples it.
func openReadShared(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(
		p,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(handle), path), nil
}
