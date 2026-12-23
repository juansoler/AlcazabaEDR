//go:build windows

package collectors

import (
	"context"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func startRansomwareDirWatch(ctx context.Context, dirs []string, out chan<- DirChangeEvent) bool {
	if len(dirs) == 0 || out == nil {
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

		go func(baseDir string, h windows.Handle) {
			buf := make([]byte, 32*1024)
			var bytesReturned uint32
			const filter = windows.FILE_NOTIFY_CHANGE_FILE_NAME |
				windows.FILE_NOTIFY_CHANGE_LAST_WRITE |
				windows.FILE_NOTIFY_CHANGE_SIZE
			var pendingOldPath string

			for {
				if ctx.Err() != nil {
					return
				}
				err := windows.ReadDirectoryChanges(h, (*byte)(unsafe.Pointer(&buf[0])), uint32(len(buf)), true, filter, &bytesReturned, nil, 0)
				if err != nil {
					return
				}
				if bytesReturned == 0 {
					continue
				}
				offset := uint32(0)
				for offset < bytesReturned {
					fni := (*windows.FileNotifyInformation)(unsafe.Pointer(&buf[offset]))
					nameLen := fni.FileNameLength / 2
					nameSlice := unsafe.Slice(&fni.FileName, nameLen)
					relName := syscall.UTF16ToString(nameSlice)
					fullPath := filepath.Join(baseDir, relName)
					if isIgnoredVCSOrCachePath(fullPath) {
						if fni.NextEntryOffset == 0 {
							break
						}
						offset += fni.NextEntryOffset
						continue
					}

					switch fni.Action {
					case windows.FILE_ACTION_ADDED:
						sendDirChange(ctx, out, DirChangeEvent{Path: fullPath, Op: "create"})
					case windows.FILE_ACTION_MODIFIED:
						sendDirChange(ctx, out, DirChangeEvent{Path: fullPath, Op: "write"})
					case windows.FILE_ACTION_RENAMED_OLD_NAME:
						pendingOldPath = fullPath
					case windows.FILE_ACTION_RENAMED_NEW_NAME:
						sendDirChange(ctx, out, DirChangeEvent{Path: fullPath, Op: "rename", OldPath: pendingOldPath})
						pendingOldPath = ""
					}

					if fni.NextEntryOffset == 0 {
						break
					}
					offset += fni.NextEntryOffset
				}
			}
		}(dir, handle)
	}
	return started
}

func sendDirChange(ctx context.Context, out chan<- DirChangeEvent, ev DirChangeEvent) {
	select {
	case out <- ev:
	case <-ctx.Done():
	default:
	}
}
