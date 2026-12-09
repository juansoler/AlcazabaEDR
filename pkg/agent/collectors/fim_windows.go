//go:build windows

package collectors

import (
	"context"
	"unsafe"

	"golang.org/x/sys/windows"
)

func startFIMRealtimeWatch(ctx context.Context, dirs []string, triggerCh chan<- struct{}) bool {
	if len(dirs) == 0 {
		return false
	}
	started := false
	for _, dir := range dirs {
		dirPtr, err := windows.UTF16PtrFromString(dir)
		if err != nil {
			continue
		}
		handle, err := windows.CreateFile(
			dirPtr,
			windows.FILE_LIST_DIRECTORY,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS,
			0,
		)
		if err != nil {
			continue
		}
		started = true

		go func(h windows.Handle) {
			<-ctx.Done()
			_ = windows.CloseHandle(h)
		}(handle)

		go func(h windows.Handle) {
			buf := make([]byte, 4096)
			var bytesReturned uint32
			const filter = windows.FILE_NOTIFY_CHANGE_FILE_NAME |
				windows.FILE_NOTIFY_CHANGE_LAST_WRITE |
				windows.FILE_NOTIFY_CHANGE_SIZE |
				windows.FILE_NOTIFY_CHANGE_ATTRIBUTES
			for {
				if ctx.Err() != nil {
					return
				}
				err := windows.ReadDirectoryChanges(h, (*byte)(unsafe.Pointer(&buf[0])), uint32(len(buf)), false, filter, &bytesReturned, nil, 0)
				if err != nil {
					return
				}
				if bytesReturned > 0 {
					select {
					case triggerCh <- struct{}{}:
					default:
					}
				}
			}
		}(handle)
	}
	return started
}
