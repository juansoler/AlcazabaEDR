//go:build linux

package collectors

import (
	"context"

	"golang.org/x/sys/unix"
)

func startFIMRealtimeWatch(ctx context.Context, dirs []string, triggerCh chan<- struct{}) bool {
	if len(dirs) == 0 {
		return false
	}
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC)
	if err != nil {
		return false
	}
	const mask = unix.IN_MODIFY | unix.IN_CREATE | unix.IN_DELETE | unix.IN_MOVED_TO | unix.IN_MOVED_FROM | unix.IN_ATTRIB
	watched := 0
	for _, dir := range dirs {
		if _, err := unix.InotifyAddWatch(fd, dir, mask); err == nil {
			watched++
		}
	}
	if watched == 0 {
		_ = unix.Close(fd)
		return false
	}

	go func() {
		<-ctx.Done()
		_ = unix.Close(fd)
	}()

	go func() {
		buf := make([]byte, 4096)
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
			if n > 0 {
				select {
				case triggerCh <- struct{}{}:
				default:
				}
			}
		}
	}()

	return true
}
