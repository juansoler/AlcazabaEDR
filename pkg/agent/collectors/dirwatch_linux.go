//go:build linux

package collectors

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

func startRansomwareDirWatch(ctx context.Context, dirs []string, out chan<- DirChangeEvent) bool {
	if len(dirs) == 0 || out == nil {
		return false
	}
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC)
	if err != nil {
		return false
	}
	const mask = unix.IN_CLOSE_WRITE | unix.IN_MOVED_TO | unix.IN_CREATE
	wdToDir := make(map[int32]string)

	addWatch := func(d string) {
		if wd, err := unix.InotifyAddWatch(fd, d, mask); err == nil {
			wdToDir[int32(wd)] = d
		}
	}
	for _, dir := range dirs {
		addWatch(dir)
		if entries, err := os.ReadDir(dir); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					addWatch(filepath.Join(dir, e.Name()))
				}
			}
		}
	}
	if len(wdToDir) == 0 {
		_ = unix.Close(fd)
		return false
	}

	go func() {
		<-ctx.Done()
		_ = unix.Close(fd)
	}()

	go func() {
		buf := make([]byte, 32*1024)
		for {
			if ctx.Err() != nil {
				return
			}
			n, err := unix.Read(fd, buf)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if err == unix.EINTR || err == unix.EAGAIN {
					continue
				}
				return
			}
			offset := 0
			for offset+unix.SizeofInotifyEvent <= n {
				ev := (*unix.InotifyEvent)(unsafe.Pointer(&buf[offset]))
				nameBytes := buf[offset+unix.SizeofInotifyEvent : offset+unix.SizeofInotifyEvent+int(ev.Len)]
				name := strings.TrimRight(string(nameBytes), "\x00")
				if baseDir, ok := wdToDir[ev.Wd]; ok && name != "" {
					full := filepath.Join(baseDir, name)
					op := "write"
					if ev.Mask&unix.IN_MOVED_TO != 0 {
						op = "rename"
					} else if ev.Mask&unix.IN_CREATE != 0 {
						op = "create"
					}
					select {
					case out <- DirChangeEvent{Path: full, Op: op}:
					default:
					}
				}
				offset += unix.SizeofInotifyEvent + int(ev.Len)
			}
		}
	}()

	return true
}
