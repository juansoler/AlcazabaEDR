//go:build windows

package sysmgmt

import (
	"context"
	"math"
	"os"
	"runtime"
	"sort"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	kernel32               = windows.NewLazySystemDLL("kernel32.dll")
	psapi                  = windows.NewLazySystemDLL("psapi.dll")
	procGlobalMemoryStatus = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetSystemTimes     = kernel32.NewProc("GetSystemTimes")
	procGetTickCount64     = kernel32.NewProc("GetTickCount64")
	procGetLogicalDrives   = kernel32.NewProc("GetLogicalDriveStringsW")
	procGetDriveType       = kernel32.NewProc("GetDriveTypeW")
	procGetDiskFreeSpaceEx = kernel32.NewProc("GetDiskFreeSpaceExW")
	procGetProcessMemory   = psapi.NewProc("GetProcessMemoryInfo")
)

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

type processMemoryCounters struct {
	CB                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

var (
	lastCPUMu   sync.Mutex
	lastIdle    uint64
	lastKernel  uint64
	lastUser    uint64
	hasLastCPU  bool
	cachedOSVer string
	cachedCPU   string
	staticOnce  sync.Once
)

func loadStaticHostInfo() {
	staticOnce.Do(func() {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, registry.QUERY_VALUE); err == nil {
			if name, _, err := k.GetStringValue("ProcessorNameString"); err == nil {
				cachedCPU = name
			}
			k.Close()
		}
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
			prod, _, _ := k.GetStringValue("ProductName")
			disp, _, _ := k.GetStringValue("DisplayVersion")
			build, _, _ := k.GetStringValue("CurrentBuildNumber")
			k.Close()
			v := prod
			if disp != "" {
				v += " " + disp
			}
			if build != "" {
				v += " (Build " + build + ")"
			}
			cachedOSVer = v
		}
	})
}

func filetimeToUint64(ft windows.Filetime) uint64 {
	return uint64(ft.HighDateTime)<<32 | uint64(ft.LowDateTime)
}

func readSystemTimes() (idle, kernel, user uint64, ok bool) {
	var ftIdle, ftKernel, ftUser windows.Filetime
	r1, _, _ := procGetSystemTimes.Call(
		uintptr(unsafe.Pointer(&ftIdle)),
		uintptr(unsafe.Pointer(&ftKernel)),
		uintptr(unsafe.Pointer(&ftUser)),
	)
	if r1 == 0 {
		return 0, 0, 0, false
	}
	return filetimeToUint64(ftIdle), filetimeToUint64(ftKernel), filetimeToUint64(ftUser), true
}

func computeCPUDelta(i1, k1, u1, i2, k2, u2 uint64) float64 {
	idleDelta := i2 - i1
	kernelDelta := k2 - k1
	userDelta := u2 - u1
	total := kernelDelta + userDelta
	if total == 0 {
		return 0
	}
	busy := float64(total - idleDelta)
	pct := (busy / float64(total)) * 100.0
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return math.Round(pct*10) / 10
}

func readMemoryInfo() (totalMB, usedMB uint64, memPct float64, swapTotalMB, swapUsedMB uint64) {
	var ms memoryStatusEx
	ms.Length = uint32(unsafe.Sizeof(ms))
	r1, _, _ := procGlobalMemoryStatus.Call(uintptr(unsafe.Pointer(&ms)))
	if r1 == 0 {
		return 0, 0, 0, 0, 0
	}
	totalMB = ms.TotalPhys / (1024 * 1024)
	usedBytes := ms.TotalPhys - ms.AvailPhys
	usedMB = usedBytes / (1024 * 1024)
	if ms.TotalPhys > 0 {
		memPct = math.Round((float64(usedBytes)/float64(ms.TotalPhys))*1000) / 10
	}
	if ms.TotalPageFile > ms.TotalPhys {
		swapTotal := ms.TotalPageFile - ms.TotalPhys
		swapAvail := uint64(0)
		if ms.AvailPageFile > ms.AvailPhys {
			swapAvail = ms.AvailPageFile - ms.AvailPhys
		}
		swapTotalMB = swapTotal / (1024 * 1024)
		if swapTotal > swapAvail {
			swapUsedMB = (swapTotal - swapAvail) / (1024 * 1024)
		}
	}
	return totalMB, usedMB, memPct, swapTotalMB, swapUsedMB
}

func readOSUptimeSec() uint64 {
	r1, _, _ := procGetTickCount64.Call()
	return uint64(r1) / 1000
}

func readFixedDisks() []DiskUsage {
	buf := make([]uint16, 256)
	r1, _, _ := procGetLogicalDrives.Call(uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])))
	if r1 == 0 {
		return nil
	}
	var disks []DiskUsage
	const driveFixed = 3
	for i := 0; i < int(r1); {
		if buf[i] == 0 {
			break
		}
		end := i
		for end < int(r1) && buf[end] != 0 {
			end++
		}
		drive := syscall.UTF16ToString(buf[i:end])
		i = end + 1

		ptr, err := syscall.UTF16PtrFromString(drive)
		if err != nil {
			continue
		}
		dt, _, _ := procGetDriveType.Call(uintptr(unsafe.Pointer(ptr)))
		if dt != driveFixed {
			continue
		}

		var freeAvail, totalBytes, totalFree uint64
		ok, _, _ := procGetDiskFreeSpaceEx.Call(
			uintptr(unsafe.Pointer(ptr)),
			uintptr(unsafe.Pointer(&freeAvail)),
			uintptr(unsafe.Pointer(&totalBytes)),
			uintptr(unsafe.Pointer(&totalFree)),
		)
		if ok == 0 || totalBytes == 0 {
			continue
		}
		usedBytes := totalBytes - totalFree
		totalGB := math.Round((float64(totalBytes)/(1024*1024*1024))*10) / 10
		usedGB := math.Round((float64(usedBytes)/(1024*1024*1024))*10) / 10
		freeGB := math.Round((float64(totalFree)/(1024*1024*1024))*10) / 10
		pct := math.Round((float64(usedBytes)/float64(totalBytes))*1000) / 10
		disks = append(disks, DiskUsage{
			Mount:       drive,
			FSType:      "NTFS",
			TotalGB:     totalGB,
			UsedGB:      usedGB,
			FreeGB:      freeGB,
			UsedPercent: pct,
		})
	}
	return disks
}

func primaryDiskSummary(disks []DiskUsage) (pct, usedGB, totalGB float64) {
	if len(disks) == 0 {
		return 0, 0, 0
	}
	sysDrive := os.Getenv("SystemDrive")
	for _, d := range disks {
		if sysDrive != "" && len(d.Mount) >= 2 && d.Mount[:2] == sysDrive {
			return d.UsedPercent, d.UsedGB, d.TotalGB
		}
	}
	return disks[0].UsedPercent, disks[0].UsedGB, disks[0].TotalGB
}

func snapshotProcesses(totalMemMB uint64) (top []ProcessResource, totalCount int) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, 0
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return nil, 0
	}

	var list []ProcessResource
	for {
		totalCount++
		name := windows.UTF16ToString(entry.ExeFile[:])
		var memMB float64
		if entry.ProcessID > 4 {
			if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, entry.ProcessID); err == nil {
				var pmc processMemoryCounters
				pmc.CB = uint32(unsafe.Sizeof(pmc))
				r1, _, _ := procGetProcessMemory.Call(uintptr(h), uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.CB))
				if r1 != 0 {
					memMB = math.Round((float64(pmc.WorkingSetSize)/(1024*1024))*10) / 10
				}
				windows.CloseHandle(h)
			}
		}
		var memPct float64
		if totalMemMB > 0 {
			memPct = math.Round((memMB/float64(totalMemMB))*1000) / 10
		}
		list = append(list, ProcessResource{
			PID:        int32(entry.ProcessID),
			Name:       name,
			MemoryMB:   memMB,
			MemPercent: memPct,
			Threads:    int32(entry.Threads),
		})
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}

	sort.Slice(list, func(i, j int) bool {
		return list[i].MemoryMB > list[j].MemoryMB
	})
	if len(list) > 15 {
		list = list[:15]
	}
	return list, totalCount
}

func countProcessesFast() int {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return 0
	}
	count := 0
	for {
		count++
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return count
}

// CollectQuickMetrics gathers lightweight resource metrics for the 30s heartbeat.
func CollectQuickMetrics() QuickMetrics {
	loadStaticHostInfo()
	totalMB, usedMB, memPct, _, _ := readMemoryInfo()
	disks := readFixedDisks()
	diskPct, diskUsed, diskTotal := primaryDiskSummary(disks)

	var cpuPct float64
	if i2, k2, u2, ok := readSystemTimes(); ok {
		lastCPUMu.Lock()
		if hasLastCPU {
			cpuPct = computeCPUDelta(lastIdle, lastKernel, lastUser, i2, k2, u2)
		}
		lastIdle, lastKernel, lastUser = i2, k2, u2
		hasLastCPU = true
		lastCPUMu.Unlock()
	}

	return QuickMetrics{
		CPUPercent:   cpuPct,
		MemPercent:   memPct,
		MemUsedMB:    usedMB,
		MemTotalMB:   totalMB,
		DiskPercent:  diskPct,
		DiskUsedGB:   diskUsed,
		DiskTotalGB:  diskTotal,
		OSUptimeSec:  readOSUptimeSec(),
		ProcessCount: countProcessesFast(),
		OSVersion:    cachedOSVer,
		CPUCores:     runtime.NumCPU(),
	}
}

// CollectResources gathers a full system resource snapshot on Windows.
func CollectResources(ctx context.Context, hostID string) SystemResources {
	loadStaticHostInfo()
	i1, k1, u1, ok1 := readSystemTimes()
	select {
	case <-ctx.Done():
	case <-time.After(250 * time.Millisecond):
	}
	var cpuPct float64
	if ok1 {
		if i2, k2, u2, ok2 := readSystemTimes(); ok2 {
			cpuPct = computeCPUDelta(i1, k1, u1, i2, k2, u2)
		}
	}

	totalMB, usedMB, memPct, swapTotal, swapUsed := readMemoryInfo()
	disks := readFixedDisks()
	topProcs, procCount := snapshotProcesses(totalMB)

	return SystemResources{
		HostID:       hostID,
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		OSVersion:    cachedOSVer,
		CPUModel:     cachedCPU,
		CPUCores:     runtime.NumCPU(),
		CPUPercent:   cpuPct,
		MemTotalMB:   totalMB,
		MemUsedMB:    usedMB,
		MemPercent:   memPct,
		SwapTotalMB:  swapTotal,
		SwapUsedMB:   swapUsed,
		Disks:        disks,
		TopProcesses: topProcs,
		ProcessCount: procCount,
		OSUptimeSec:  readOSUptimeSec(),
		CollectedAt:  time.Now().Unix(),
	}
}
