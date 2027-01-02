//go:build linux

package collectors

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const procCNMcastListen uint32 = 1

// startRealtimeProcessMonitor subscribes to Linux kernel process exec events
// via NETLINK_CONNECTOR (CN_IDX_PROC) so short-lived processes are captured
// immediately. Returns false if insufficient privileges (e.g. non-root),
// in which case ProcessCollector falls back to /proc polling.
func (c *ProcessCollector) startRealtimeProcessMonitor(ctx context.Context, eventCh chan<- interface{}) (bool, func() bool) {
	if os.Getenv("SENTINEL_DISABLE_LINUX_REALTIME") == "true" {
		return false, nil
	}

	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_CONNECTOR)
	if err != nil {
		log.Printf("process collector: netlink proc_connector unavailable (%v), using /proc polling", err)
		return false, nil
	}

	addr := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Pid:    uint32(os.Getpid()),
		Groups: cnIdxProc,
	}
	if err := unix.Bind(fd, addr); err != nil {
		_ = unix.Close(fd)
		log.Printf("process collector: netlink bind failed (%v), using /proc polling", err)
		return false, nil
	}

	// Send PROC_CN_MCAST_LISTEN to subscribe to process events.
	if err := sendProcConnectorOp(fd, procCNMcastListen); err != nil {
		_ = unix.Close(fd)
		log.Printf("process collector: netlink subscribe failed (%v), using /proc polling", err)
		return false, nil
	}

	log.Printf("process collector: real-time Linux proc_connector monitor active")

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
			n, _, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if err == unix.EINTR || err == unix.EAGAIN {
					continue
				}
				return
			}
			pid, _, ok := ParseProcConnectorExec(buf[:n])
			if !ok {
				continue
			}
			c.handleLinuxExec(ctx, pid, eventCh)
		}
	}()

	return true, nil
}

func sendProcConnectorOp(fd int, op uint32) error {
	// nlmsghdr (16) + cn_msg (20) + op (4) = 40 bytes
	msg := make([]byte, 40)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
	binary.LittleEndian.PutUint16(msg[4:6], unix.NLMSG_DONE)
	binary.LittleEndian.PutUint32(msg[12:16], uint32(os.Getpid()))
	binary.LittleEndian.PutUint32(msg[16:20], cnIdxProc)
	binary.LittleEndian.PutUint32(msg[20:24], cnValProc)
	binary.LittleEndian.PutUint16(msg[32:34], 4) // cn_msg.len
	binary.LittleEndian.PutUint32(msg[36:40], op)
	return unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
}

func (c *ProcessCollector) handleLinuxExec(ctx context.Context, pid uint32, eventCh chan<- interface{}) {
	comm, ppid, session, startTime := readProcStat(int(pid))
	if comm == "" {
		return
	}
	cmdline := readProcCmdline(int(pid))
	exe := readProcExePath(int(pid))
	if exe == "" && cmdline == "" {
		return
	}
	if exe != "" {
		comm = filepath.Base(strings.TrimSuffix(exe, " (deleted)"))
	}

	bootTime := readBootTime()
	created := bootTime + startTime/clockTicks
	if created <= 0 {
		created = time.Now().Unix()
	}

	isContainer := detectLinuxContainerProcess(int(pid), exe)

	entry := ProcessEntry{
		Name:            comm,
		ProcessID:       pid,
		ParentProcessID: uint32(ppid),
		ExePath:         exe,
		CommandLine:     cmdline,
		CreateTime:      created,
		SessionID:       int(session),
		IsContainer:     isContainer,
	}

	byPID, fresh := c.recordRealtimeEntry(entry)
	if !fresh {
		return
	}

	data := c.describe(entry, byPID, false)
	if cgroupRaw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid)); err == nil {
		if IsContainerCgroup(string(cgroupRaw)) {
			data.IsContainer = true
		}
		if rt, cid := ParseCgroupContainer(string(cgroupRaw)); rt != "" && cid != "" {
			if data.Username == "" || data.Username == unknownUser {
				data.Username = fmt.Sprintf("%s:%s", rt, cid)
			}
		}
	}

	select {
	case eventCh <- data:
	case <-ctx.Done():
	}
}
