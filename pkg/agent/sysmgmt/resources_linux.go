//go:build linux

package sysmgmt

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	lastLinuxCPUMu         sync.Mutex
	lastLinuxIdle          uint64
	lastLinuxTotal         uint64
	hasLinuxCPU            bool
	lastLinuxDiskMu        sync.Mutex
	lastLinuxDiskStats     map[string]linuxDiskStat
	lastLinuxDiskAt        time.Time
	lastLinuxDiskIOPct     float64
	lastLinuxDiskReadMBps  float64
	lastLinuxDiskWriteMBps float64
)

type linuxDiskStat struct {
	readSectors  uint64
	writeSectors uint64
	ioTicks      uint64
}

func discoverLinuxBlockDevices() map[string]bool {
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return nil
	}
	allowed := make(map[string]bool)
	dmFallback := make(map[string]bool)
	for _, e := range entries {
		name := e.Name()
		switch {
		case strings.HasPrefix(name, "loop"),
			strings.HasPrefix(name, "ram"),
			strings.HasPrefix(name, "zram"),
			strings.HasPrefix(name, "fd"),
			strings.HasPrefix(name, "sr"),
			strings.HasPrefix(name, "md"):
			continue
		case strings.HasPrefix(name, "dm-"):
			dmFallback[name] = true
			continue
		default:
			allowed[name] = true
		}
	}
	if len(allowed) == 0 && len(dmFallback) > 0 {
		return dmFallback
	}
	return allowed
}

func parseProcDiskstats(raw string, allowed map[string]bool) map[string]linuxDiskStat {
	out := make(map[string]linuxDiskStat)
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 13 {
			continue
		}
		name := fields[2]
		if len(allowed) > 0 && !allowed[name] {
			continue
		}
		readSectors, err1 := strconv.ParseUint(fields[5], 10, 64)
		writeSectors, err2 := strconv.ParseUint(fields[9], 10, 64)
		ioTicks, err3 := strconv.ParseUint(fields[12], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		out[name] = linuxDiskStat{
			readSectors:  readSectors,
			writeSectors: writeSectors,
			ioTicks:      ioTicks,
		}
	}
	return out
}

func readLinuxDiskStats() map[string]linuxDiskStat {
	raw, err := os.ReadFile("/proc/diskstats")
	if err != nil {
		return nil
	}
	return parseProcDiskstats(string(raw), discoverLinuxBlockDevices())
}

func computeLinuxDiskIODelta(prev, cur map[string]linuxDiskStat, dt time.Duration) (ioPct, readMBps, writeMBps float64) {
	secs := dt.Seconds()
	dtMs := secs * 1000.0
	if secs <= 0 || dtMs <= 0 {
		return 0, 0, 0
	}
	var totalReadBytes, totalWriteBytes float64
	var maxPct float64
	for name, c := range cur {
		p, ok := prev[name]
		if !ok {
			continue
		}
		if c.readSectors >= p.readSectors {
			totalReadBytes += float64(c.readSectors-p.readSectors) * 512.0
		}
		if c.writeSectors >= p.writeSectors {
			totalWriteBytes += float64(c.writeSectors-p.writeSectors) * 512.0
		}
		if c.ioTicks >= p.ioTicks {
			pct := (float64(c.ioTicks-p.ioTicks) / dtMs) * 100.0
			if pct > maxPct {
				maxPct = pct
			}
		}
	}
	if maxPct > 100 {
		maxPct = 100
	}
	if maxPct < 0 {
		maxPct = 0
	}
	ioPct = math.Round(maxPct*10) / 10
	readMBps = math.Round((totalReadBytes/(secs*1024*1024))*10) / 10
	writeMBps = math.Round((totalWriteBytes/(secs*1024*1024))*10) / 10
	return ioPct, readMBps, writeMBps
}

func sampleQuickLinuxDiskIO() (ioPct, readMBps, writeMBps float64) {
	lastLinuxDiskMu.Lock()
	defer lastLinuxDiskMu.Unlock()

	now := time.Now()
	if len(lastLinuxDiskStats) == 0 {
		lastLinuxDiskStats = readLinuxDiskStats()
		lastLinuxDiskAt = now
		return 0, 0, 0
	}
	dt := now.Sub(lastLinuxDiskAt)
	if dt < time.Second {
		return lastLinuxDiskIOPct, lastLinuxDiskReadMBps, lastLinuxDiskWriteMBps
	}
	cur := readLinuxDiskStats()
	if len(cur) > 0 {
		ioPct, readMBps, writeMBps = computeLinuxDiskIODelta(lastLinuxDiskStats, cur, dt)
		lastLinuxDiskStats = cur
		lastLinuxDiskAt = now
		lastLinuxDiskIOPct = ioPct
		lastLinuxDiskReadMBps = readMBps
		lastLinuxDiskWriteMBps = writeMBps
	}
	return lastLinuxDiskIOPct, lastLinuxDiskReadMBps, lastLinuxDiskWriteMBps
}

func readProcStatCPU() (idle, total uint64, ok bool) {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return 0, 0, false
		}
		var sum uint64
		var idleVal uint64
		for idx, f := range fields[1:] {
			v, err := strconv.ParseUint(f, 10, 64)
			if err != nil {
				continue
			}
			sum += v
			if idx == 3 || idx == 4 { // idle + iowait
				idleVal += v
			}
		}
		return idleVal, sum, true
	}
	return 0, 0, false
}

func computeLinuxCPUDelta(i1, t1, i2, t2 uint64) float64 {
	if t2 <= t1 {
		return 0
	}
	totalDelta := t2 - t1
	idleDelta := uint64(0)
	if i2 > i1 {
		idleDelta = i2 - i1
	}
	if idleDelta >= totalDelta {
		return 0
	}
	pct := (float64(totalDelta-idleDelta) / float64(totalDelta)) * 100.0
	return math.Round(pct*10) / 10
}

func readLinuxMemInfo() (totalMB, usedMB uint64, memPct float64, swapTotalMB, swapUsedMB uint64) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, 0, 0, 0
	}
	vals := make(map[string]uint64)
	for _, line := range strings.Split(string(raw), "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		fields := strings.Fields(parts[1])
		if len(fields) == 0 {
			continue
		}
		if v, err := strconv.ParseUint(fields[0], 10, 64); err == nil {
			vals[strings.TrimSpace(parts[0])] = v // kB
		}
	}
	totalKB := vals["MemTotal"]
	availKB := vals["MemAvailable"]
	if availKB == 0 {
		availKB = vals["MemFree"] + vals["Buffers"] + vals["Cached"]
	}
	var usedKB uint64
	if totalKB > availKB {
		usedKB = totalKB - availKB
	}
	totalMB = totalKB / 1024
	usedMB = usedKB / 1024
	if totalKB > 0 {
		memPct = math.Round((float64(usedKB)/float64(totalKB))*1000) / 10
	}
	swapTotalKB := vals["SwapTotal"]
	swapFreeKB := vals["SwapFree"]
	swapTotalMB = swapTotalKB / 1024
	if swapTotalKB > swapFreeKB {
		swapUsedMB = (swapTotalKB - swapFreeKB) / 1024
	}
	return totalMB, usedMB, memPct, swapTotalMB, swapUsedMB
}

func readLinuxUptime() uint64 {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0
	}
	f, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || f < 0 {
		return 0
	}
	return uint64(f)
}

func readLinuxLoadAvg() [3]float64 {
	var out [3]float64
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return out
	}
	fields := strings.Fields(string(raw))
	for i := 0; i < 3 && i < len(fields); i++ {
		if v, err := strconv.ParseFloat(fields[i], 64); err == nil {
			out[i] = v
		}
	}
	return out
}

func readLinuxOSAndCPU() (osVer, cpuModel string) {
	if raw, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				osVer = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"'\r")
				break
			}
		}
	}
	if raw, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "model name") {
				parts := strings.SplitN(line, ":", 2)
				if len(parts) == 2 {
					cpuModel = strings.TrimSpace(parts[1])
					break
				}
			}
		}
	}
	return osVer, cpuModel
}

func readLinuxDisks() []DiskUsage {
	raw, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return nil
	}
	seenMount := make(map[string]bool)
	var disks []DiskUsage
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		dev, mount, fsType := fields[0], fields[1], fields[2]
		if !strings.HasPrefix(dev, "/dev/") || seenMount[mount] {
			continue
		}
		if strings.HasPrefix(mount, "/snap/") || fsType == "squashfs" {
			continue
		}
		var st syscall.Statfs_t
		if err := syscall.Statfs(mount, &st); err != nil || st.Blocks == 0 {
			continue
		}
		seenMount[mount] = true
		totalBytes := st.Blocks * uint64(st.Bsize)
		freeBytes := st.Bavail * uint64(st.Bsize)
		usedBytes := uint64(0)
		if totalBytes > st.Bfree*uint64(st.Bsize) {
			usedBytes = totalBytes - st.Bfree*uint64(st.Bsize)
		}
		totalGB := math.Round((float64(totalBytes)/(1024*1024*1024))*10) / 10
		usedGB := math.Round((float64(usedBytes)/(1024*1024*1024))*10) / 10
		freeGB := math.Round((float64(freeBytes)/(1024*1024*1024))*10) / 10
		pct := math.Round((float64(usedBytes)/float64(totalBytes))*1000) / 10
		disks = append(disks, DiskUsage{
			Mount:       mount,
			FSType:      fsType,
			TotalGB:     totalGB,
			UsedGB:      usedGB,
			FreeGB:      freeGB,
			UsedPercent: pct,
		})
	}
	return disks
}

func readLinuxNetIO() []NetIOStat {
	raw, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return nil
	}
	var out []NetIOStat
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.Contains(line, ":") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		iface := strings.TrimSpace(parts[0])
		if iface == "" || iface == "lo" {
			continue
		}
		fields := strings.Fields(parts[1])
		if len(fields) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		out = append(out, NetIOStat{
			Interface: iface,
			BytesRecv: rx,
			BytesSent: tx,
		})
	}
	return out
}

func readLinuxProcesses(totalMemMB uint64) (top []ProcessResource, totalCount int) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, 0
	}
	var list []ProcessResource
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		totalCount++
		statusRaw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "status"))
		if err != nil {
			continue
		}
		var name string
		var rssKB uint64
		var threads int32
		for _, line := range strings.Split(string(statusRaw), "\n") {
			switch {
			case strings.HasPrefix(line, "Name:"):
				name = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
			case strings.HasPrefix(line, "VmRSS:"):
				fields := strings.Fields(strings.TrimPrefix(line, "VmRSS:"))
				if len(fields) > 0 {
					rssKB, _ = strconv.ParseUint(fields[0], 10, 64)
				}
			case strings.HasPrefix(line, "Threads:"):
				if t, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "Threads:"))); err == nil {
					threads = int32(t)
				}
			}
		}
		memMB := math.Round((float64(rssKB)/1024.0)*10) / 10
		var memPct float64
		if totalMemMB > 0 {
			memPct = math.Round((memMB/float64(totalMemMB))*1000) / 10
		}
		list = append(list, ProcessResource{
			PID:        int32(pid),
			Name:       name,
			MemoryMB:   memMB,
			MemPercent: memPct,
			Threads:    threads,
		})
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].MemoryMB > list[j].MemoryMB
	})
	if len(list) > 15 {
		list = list[:15]
	}
	return list, totalCount
}

func countLinuxProcessesFast() int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	count := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err == nil {
			count++
		}
	}
	return count
}

// CollectQuickMetrics gathers lightweight resource metrics for the 30s heartbeat.
func CollectQuickMetrics() QuickMetrics {
	totalMB, usedMB, memPct, _, _ := readLinuxMemInfo()
	disks := readLinuxDisks()
	var diskPct, diskUsed, diskTotal float64
	for _, d := range disks {
		if d.Mount == "/" {
			diskPct, diskUsed, diskTotal = d.UsedPercent, d.UsedGB, d.TotalGB
			break
		}
	}
	if diskTotal == 0 && len(disks) > 0 {
		diskPct, diskUsed, diskTotal = disks[0].UsedPercent, disks[0].UsedGB, disks[0].TotalGB
	}
	var cpuPct float64
	if i2, t2, ok := readProcStatCPU(); ok {
		lastLinuxCPUMu.Lock()
		if hasLinuxCPU {
			cpuPct = computeLinuxCPUDelta(lastLinuxIdle, lastLinuxTotal, i2, t2)
		}
		lastLinuxIdle, lastLinuxTotal = i2, t2
		hasLinuxCPU = true
		lastLinuxCPUMu.Unlock()
	}
	diskIOPct, diskReadMBps, diskWriteMBps := sampleQuickLinuxDiskIO()
	osVer, _ := readLinuxOSAndCPU()
	return QuickMetrics{
		CPUPercent:    cpuPct,
		MemPercent:    memPct,
		MemUsedMB:     usedMB,
		MemTotalMB:    totalMB,
		DiskPercent:   diskPct,
		DiskUsedGB:    diskUsed,
		DiskTotalGB:   diskTotal,
		DiskIOPercent: diskIOPct,
		DiskReadMBps:  diskReadMBps,
		DiskWriteMBps: diskWriteMBps,
		OSUptimeSec:   readLinuxUptime(),
		ProcessCount:  countLinuxProcessesFast(),
		OSVersion:     osVer,
		CPUCores:      runtime.NumCPU(),
	}
}

// CollectResources gathers a full system resource snapshot on Linux.
func CollectResources(ctx context.Context, hostID string) SystemResources {
	i1, t1, ok1 := readProcStatCPU()
	d1 := readLinuxDiskStats()
	d1At := time.Now()
	select {
	case <-ctx.Done():
	case <-time.After(250 * time.Millisecond):
	}
	var cpuPct float64
	if ok1 {
		if i2, t2, ok2 := readProcStatCPU(); ok2 {
			cpuPct = computeLinuxCPUDelta(i1, t1, i2, t2)
		}
	}
	var diskIOPct, diskReadMBps, diskWriteMBps float64
	if len(d1) > 0 {
		if d2 := readLinuxDiskStats(); len(d2) > 0 {
			diskIOPct, diskReadMBps, diskWriteMBps = computeLinuxDiskIODelta(d1, d2, time.Since(d1At))
		}
	}
	totalMB, usedMB, memPct, swapTotal, swapUsed := readLinuxMemInfo()
	osVer, cpuModel := readLinuxOSAndCPU()
	disks := readLinuxDisks()
	topProcs, procCount := readLinuxProcesses(totalMB)

	return SystemResources{
		HostID:        hostID,
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		OSVersion:     osVer,
		CPUModel:      cpuModel,
		CPUCores:      runtime.NumCPU(),
		CPUPercent:    cpuPct,
		LoadAvg:       readLinuxLoadAvg(),
		MemTotalMB:    totalMB,
		MemUsedMB:     usedMB,
		MemPercent:    memPct,
		SwapTotalMB:   swapTotal,
		SwapUsedMB:    swapUsed,
		Disks:         disks,
		DiskIOPercent: diskIOPct,
		DiskReadMBps:  diskReadMBps,
		DiskWriteMBps: diskWriteMBps,
		NetIO:         readLinuxNetIO(),
		TopProcesses:  topProcs,
		ProcessCount:  procCount,
		OSUptimeSec:   readLinuxUptime(),
		CollectedAt:   time.Now().Unix(),
	}
}
