//go:build windows

package collectors

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	advapi32                = windows.NewLazySystemDLL("advapi32.dll")
	procStartTraceW         = advapi32.NewProc("StartTraceW")
	procControlTraceW       = advapi32.NewProc("ControlTraceW")
	procEnableTraceEx2      = advapi32.NewProc("EnableTraceEx2")
	procOpenTraceW          = advapi32.NewProc("OpenTraceW")
	procProcessTrace        = advapi32.NewProc("ProcessTrace")
	procCloseTrace          = advapi32.NewProc("CloseTrace")
	kernelProcessProviderID = windows.GUID{
		Data1: 0x22fb2cd6,
		Data2: 0x0e7b,
		Data3: 0x422b,
		Data4: [8]byte{0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16},
	}
	dnsClientProviderID = windows.GUID{
		Data1: 0x1c95126e,
		Data2: 0x7eea,
		Data3: 0x49a9,
		Data4: [8]byte{0xa3, 0xfe, 0xa3, 0x78, 0xb0, 0x3d, 0xdb, 0x4d},
	}
	kernelRegistryProviderID = windows.GUID{
		Data1: 0x70eb4f03,
		Data2: 0xc1de,
		Data3: 0x4f73,
		Data4: [8]byte{0xa0, 0x51, 0x33, 0xd1, 0x3d, 0x54, 0x13, 0xbd},
	}
)

const (
	etwSessionName            = "SentinelProcessETW"
	wnodeFlagTracedGUID       = 0x00020000
	eventTraceRealTimeMode    = 0x00000100
	eventTraceControlStop     = 1
	eventControlCodeEnable    = 1
	traceLevelInformational   = 4
	kernelProcessKeywordStart = 0x10
	eventIDProcessStart       = 1
	eventIDDNSQuery           = 3006
	eventIDDNSQueryComplete   = 3008
	eventIDRegCreateKey       = 1
	eventIDRegSetValueKey     = 5
	eventIDRegDeleteValueKey  = 6
	processTraceModeRealTime  = 0x00000100
	processTraceModeEventRec  = 0x10000000
)

type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadId      windows.Handle
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

type wnodeHeader struct {
	BufferSize        uint32
	ProviderId        uint32
	HistoricalContext uint64
	TimeStamp         int64
	Guid              windows.GUID
	ClientContext     uint32
	Flags             uint32
}

type eventDescriptor struct {
	Id      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

type eventHeader struct {
	Size            uint16
	HeaderType      uint16
	Flags           uint16
	EventProperty   uint16
	ThreadId        uint32
	ProcessId       uint32
	TimeStamp       int64
	ProviderId      windows.GUID
	EventDescriptor eventDescriptor
	KernelTime      uint32
	UserTime        uint32
	ActivityId      windows.GUID
}

type eventRecord struct {
	EventHeader       eventHeader
	BufferContext     [4]byte
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      uintptr
	UserData          unsafe.Pointer
	UserContext       uintptr
}

type eventTraceLogfileW struct {
	LogFileName         *uint16
	LoggerName          *uint16
	CurrentTime         int64
	BuffersRead         uint32
	ProcessTraceMode    uint32
	CurrentEvent        [256]byte
	LogfileHeader       [256]byte
	BufferCallback      uintptr
	BufferSize          uint32
	Filled              uint32
	EventsLost          uint32
	EventRecordCallback uintptr
	IsKernelTrace       uint32
	Context             uintptr
}

// startRealtimeProcessMonitor subscribes to Microsoft-Windows-Kernel-Process
// via ETW so short-lived processes are captured immediately. Returns false if
// ETW cannot be started (e.g. insufficient privileges), in which case the
// caller falls back to polling.
func (c *ProcessCollector) startRealtimeProcessMonitor(ctx context.Context, eventCh chan<- interface{}) bool {
	if os.Getenv("SENTINEL_DISABLE_ETW") == "true" {
		return false
	}

	sessionHandle, traceHandle, propsBuf, err := openKernelProcessETW(c, ctx, eventCh)
	if err != nil {
		log.Printf("process collector: ETW unavailable (%v), falling back to polling", err)
		return false
	}

	log.Printf("process collector: real-time ETW monitor active (%s)", etwSessionName)

	go func() {
		<-ctx.Done()
		_, _, _ = procCloseTrace.Call(uintptr(traceHandle))
		stopETWSession(sessionHandle, propsBuf)
	}()

	go func() {
		r1, _, _ := procProcessTrace.Call(
			uintptr(unsafe.Pointer(&traceHandle)),
			1,
			0,
			0,
		)
		if r1 != 0 && ctx.Err() == nil {
			log.Printf("process collector: ProcessTrace exited with code %d", r1)
		}
	}()

	return true
}

var (
	etwCallbackOnce sync.Once
	etwCallbackPtr  uintptr
	etwActiveMu     sync.RWMutex
	etwActiveSink   *etwSink
)

type etwSink struct {
	collector *ProcessCollector
	ctx       context.Context
	eventCh   chan<- interface{}
}

func getETWCallback() uintptr {
	etwCallbackOnce.Do(func() {
		etwCallbackPtr = windows.NewCallback(func(rec *eventRecord) uintptr {
			etwActiveMu.RLock()
			sink := etwActiveSink
			etwActiveMu.RUnlock()
			if sink == nil || rec == nil {
				return 0
			}
			switch rec.EventHeader.ProviderId {
			case kernelProcessProviderID:
				if rec.EventHeader.EventDescriptor.Id == eventIDProcessStart {
					sink.handleProcessStart(rec)
				}
			case dnsClientProviderID:
				if rec.EventHeader.EventDescriptor.Id == eventIDDNSQuery || rec.EventHeader.EventDescriptor.Id == eventIDDNSQueryComplete {
					sink.handleDNSQuery(rec)
				}
			case kernelRegistryProviderID:
				id := rec.EventHeader.EventDescriptor.Id
				if id == eventIDRegCreateKey || id == eventIDRegSetValueKey || id == eventIDRegDeleteValueKey {
					sink.handleRegistryEvent(rec)
				}
			}
			return 0
		})
	})
	return etwCallbackPtr
}

func (s *etwSink) handleProcessStart(rec *eventRecord) {
	pid, ppid, imageName, ok := parseProcessStartUserData(rec.UserData, rec.UserDataLength)
	if !ok || pid == 0 {
		return
	}

	exePath, cmdline, created := queryProcess(pid)
	if exePath == "" {
		exePath = imageName
	}
	if created == 0 {
		created = time.Now().Unix()
	}

	entry := ProcessEntry{
		Name:            filepath.Base(exePath),
		ProcessID:       pid,
		ParentProcessID: ppid,
		ExePath:         exePath,
		CommandLine:     cmdline,
		CreateTime:      created,
	}

	s.collector.mu.Lock()
	byPID := make(map[uint32]ProcessEntry, len(s.collector.snapshot)+1)
	for k, v := range s.collector.snapshot {
		byPID[k] = v
	}
	byPID[pid] = entry
	s.collector.snapshot = byPID
	s.collector.mu.Unlock()

	data := s.collector.describe(entry, byPID, false)
	select {
	case s.eventCh <- data:
	case <-s.ctx.Done():
	}
}

func (s *etwSink) handleDNSQuery(rec *eventRecord) {
	if rec.UserData == nil || rec.UserDataLength == 0 {
		return
	}
	buf := unsafe.Slice((*byte)(rec.UserData), rec.UserDataLength)
	qname, ok := ParseDNSClientUserData(buf)
	if !ok {
		return
	}
	pid := int(rec.EventHeader.ProcessId)
	procName, procPath, _ := s.collector.LookupProcess(pid)
	select {
	case s.eventCh <- &DNSQueryData{
		QueryName:   qname,
		PID:         pid,
		ProcessName: procName,
		ProcessPath: procPath,
		Timestamp:   time.Now().Unix(),
	}:
	default:
	}
}

func (s *etwSink) handleRegistryEvent(rec *eventRecord) {
	if rec.UserData == nil || rec.UserDataLength == 0 {
		return
	}
	buf := unsafe.Slice((*byte)(rec.UserData), rec.UserDataLength)
	targetPath, ok := ParseKernelRegistryUserData(buf)
	if !ok {
		return
	}
	interesting, sev := ClassifyRegistryPersistencePath(targetPath)
	if !interesting {
		return
	}
	op := "set"
	switch rec.EventHeader.EventDescriptor.Id {
	case eventIDRegCreateKey:
		op = "create"
	case eventIDRegDeleteValueKey:
		op = "delete"
	}
	pid := int(rec.EventHeader.ProcessId)
	procName, _, _ := s.collector.LookupProcess(pid)
	select {
	case s.eventCh <- &RegistryData{
		Operation:    op,
		TargetObject: targetPath,
		PID:          pid,
		ProcessName:  procName,
		Severity:     sev,
		Timestamp:    time.Now().Unix(),
	}:
	default:
	}
}

// parseProcessStartUserData extracts ProcessID, ParentProcessID and ImageName
// from Microsoft-Windows-Kernel-Process ProcessStart (ID 1) event payload.
func parseProcessStartUserData(ptr unsafe.Pointer, length uint16) (pid, ppid uint32, image string, ok bool) {
	if ptr == nil || length < 24 {
		return 0, 0, "", false
	}
	buf := unsafe.Slice((*byte)(ptr), length)
	pid = binary.LittleEndian.Uint32(buf[0:4])
	// Standard Kernel-Process v1/v2/v3 layout on x64:
	// 0: ProcessID (4), 4: CreateTime (8), 12: ParentProcessID (4), 16: SessionID (4), 20: Flags (4), 24: ImageName (ANSI/UTF16Z)
	ppid = binary.LittleEndian.Uint32(buf[12:16])
	if len(buf) > 20 {
		image = readNullTerminatedUTF16OrASCII(buf[20:])
	}
	return pid, ppid, image, true
}

func readNullTerminatedUTF16OrASCII(b []byte) string {
	// Heuristic: if every second byte is 0, treat as UTF-16LE; otherwise ASCII.
	if len(b) >= 4 && b[1] == 0 && b[3] == 0 {
		u16 := make([]uint16, 0, len(b)/2)
		for i := 0; i+1 < len(b); i += 2 {
			v := binary.LittleEndian.Uint16(b[i : i+2])
			if v == 0 {
				break
			}
			u16 = append(u16, v)
		}
		return windows.UTF16ToString(u16)
	}
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func openKernelProcessETW(c *ProcessCollector, ctx context.Context, eventCh chan<- interface{}) (windows.Handle, windows.Handle, []byte, error) {
	nameUTF16, err := windows.UTF16FromString(etwSessionName)
	if err != nil {
		return 0, 0, nil, err
	}
	propSize := unsafe.Sizeof(eventTraceProperties{})
	bufSize := int(propSize) + len(nameUTF16)*2 + 16
	buf := make([]byte, bufSize)

	props := (*eventTraceProperties)(unsafe.Pointer(&buf[0]))
	props.Wnode.BufferSize = uint32(bufSize)
	props.Wnode.Flags = wnodeFlagTracedGUID
	props.Wnode.ClientContext = 1
	props.LogFileMode = eventTraceRealTimeMode
	props.LoggerNameOffset = uint32(propSize)
	copy(buf[propSize:], unsafe.Slice((*byte)(unsafe.Pointer(&nameUTF16[0])), len(nameUTF16)*2))

	// Stop any stale session with the same name first.
	_, _, _ = procControlTraceW.Call(0, uintptr(unsafe.Pointer(&nameUTF16[0])), uintptr(unsafe.Pointer(&buf[0])), eventTraceControlStop)

	var sessionHandle windows.Handle
	r1, _, _ := procStartTraceW.Call(
		uintptr(unsafe.Pointer(&sessionHandle)),
		uintptr(unsafe.Pointer(&nameUTF16[0])),
		uintptr(unsafe.Pointer(&buf[0])),
	)
	if r1 != 0 {
		return 0, 0, nil, fmt.Errorf("StartTraceW failed: error %d", r1)
	}

	r1, _, _ = procEnableTraceEx2.Call(
		uintptr(sessionHandle),
		uintptr(unsafe.Pointer(&kernelProcessProviderID)),
		eventControlCodeEnable,
		traceLevelInformational,
		kernelProcessKeywordStart,
		0,
		0,
		0,
	)
	if r1 != 0 {
		stopETWSession(sessionHandle, buf)
		return 0, 0, nil, fmt.Errorf("EnableTraceEx2 failed: error %d", r1)
	}

	// Best-effort enable DNS-Client and Kernel-Registry providers on the same ETW session.
	if os.Getenv("SENTINEL_ETW_DNS") != "false" {
		if rDNS, _, _ := procEnableTraceEx2.Call(
			uintptr(sessionHandle),
			uintptr(unsafe.Pointer(&dnsClientProviderID)),
			eventControlCodeEnable,
			traceLevelInformational,
			0x10,
			0, 0, 0,
		); rDNS != 0 {
			log.Printf("process collector: optional DNS ETW provider not enabled (code %d)", rDNS)
		}
	}
	if os.Getenv("SENTINEL_ETW_REGISTRY") != "false" {
		if rReg, _, _ := procEnableTraceEx2.Call(
			uintptr(sessionHandle),
			uintptr(unsafe.Pointer(&kernelRegistryProviderID)),
			eventControlCodeEnable,
			traceLevelInformational,
			0x0f,
			0, 0, 0,
		); rReg != 0 {
			log.Printf("process collector: optional Registry ETW provider not enabled (code %d)", rReg)
		}
	}

	etwActiveMu.Lock()
	etwActiveSink = &etwSink{collector: c, ctx: ctx, eventCh: eventCh}
	etwActiveMu.Unlock()

	var logfile eventTraceLogfileW
	logfile.LoggerName = &nameUTF16[0]
	logfile.ProcessTraceMode = processTraceModeRealTime | processTraceModeEventRec
	logfile.EventRecordCallback = getETWCallback()

	traceHandle, _, _ := procOpenTraceW.Call(uintptr(unsafe.Pointer(&logfile)))
	if traceHandle == ^uintptr(0) {
		stopETWSession(sessionHandle, buf)
		return 0, 0, nil, fmt.Errorf("OpenTraceW failed")
	}

	return sessionHandle, windows.Handle(traceHandle), buf, nil
}

func stopETWSession(sessionHandle windows.Handle, buf []byte) {
	if sessionHandle != 0 && len(buf) > 0 {
		_, _, _ = procControlTraceW.Call(uintptr(sessionHandle), 0, uintptr(unsafe.Pointer(&buf[0])), eventTraceControlStop)
	}
}
