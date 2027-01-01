//go:build windows

package collectors

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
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
	dnsClientKeywordAll       = 0x8000000000000000
	// Kernel-Registry keywords: CreateKey(0x1000) | OpenKey(0x2000) | SetValueKey(0x100) | DeleteValueKey(0x200) | CloseKey(0x1)
	kernelRegistryKeywordMods = 0x3301
	eventIDProcessStart       = 1
	eventIDDNSQuery           = 3006
	eventIDDNSQueryComplete   = 3008
	eventIDRegCreateKey       = 1
	eventIDRegOpenKey         = 2
	eventIDRegSetValueKey     = 5
	eventIDRegDeleteValueKey  = 6
	eventIDRegCloseKey        = 7
	processTraceModeRealTime  = 0x00000100
	processTraceModeEventRec  = 0x10000000
	maxETWUserDataCopyBytes   = 4096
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

// eventTraceHeader matches Windows SDK EVENT_TRACE_HEADER (48 bytes).
type eventTraceHeader struct {
	Size           uint16
	FieldTypeFlags uint16
	Class          uint32
	ThreadId       uint32
	ProcessId      uint32
	TimeStamp      int64
	Guid           windows.GUID
	ClientContext  uint64
}

// eventTrace matches Windows SDK EVENT_TRACE (88 bytes on x64).
type eventTrace struct {
	Header           eventTraceHeader
	InstanceId       uint32
	ParentInstanceId uint32
	ParentGuid       windows.GUID
	MofData          uintptr
	MofLength        uint32
	ClientContext    uint32
}

// timeZoneInformation matches Windows SDK TIME_ZONE_INFORMATION (172 bytes).
type timeZoneInformation struct {
	Bias         int32
	StandardName [32]uint16
	StandardDate windows.Systemtime
	StandardBias int32
	DaylightName [32]uint16
	DaylightDate windows.Systemtime
	DaylightBias int32
}

// traceLogfileHeader matches Windows SDK TRACE_LOGFILE_HEADER (280 bytes on x64).
type traceLogfileHeader struct {
	BufferSize         uint32
	Version            uint32
	ProviderVersion    uint32
	NumberOfProcessors uint32
	EndTime            int64
	TimerResolution    uint32
	MaximumFileSize    uint32
	LogFileMode        uint32
	BuffersWritten     uint32
	LogInstanceGuid    windows.GUID
	LoggerName         uintptr
	LogFileName        uintptr
	TimeZone           timeZoneInformation
	BootTime           int64
	PerfFreq           int64
	StartTime          int64
	ReservedFlags      uint32
	BuffersLost        uint32
}

// eventTraceLogfileW matches Windows SDK EVENT_TRACE_LOGFILEW (448 bytes on x64,
// with EventRecordCallback at exact offset 424).
type eventTraceLogfileW struct {
	LogFileName         *uint16
	LoggerName          *uint16
	CurrentTime         int64
	BuffersRead         uint32
	ProcessTraceMode    uint32
	CurrentEvent        eventTrace
	LogfileHeader       traceLogfileHeader
	BufferCallback      uintptr
	BufferSize          uint32
	Filled              uint32
	EventsLost          uint32
	EventRecordCallback uintptr
	IsKernelTrace       uint32
	Context             uintptr
}

type etwRawEvent struct {
	providerID windows.GUID
	eventID    uint16
	version    uint8
	processID  uint32
	data       []byte
}

// startRealtimeProcessMonitor subscribes to Microsoft-Windows-Kernel-Process
// via ETW so short-lived processes are captured immediately. Returns false if
// ETW cannot be started (e.g. insufficient privileges), in which case the
// caller falls back to polling. The second return value reports whether the
// real-time callback is actively healthy and delivering events.
func (c *ProcessCollector) startRealtimeProcessMonitor(ctx context.Context, eventCh chan<- interface{}) (bool, func() bool) {
	if os.Getenv("SENTINEL_DISABLE_ETW") == "true" {
		return false, nil
	}

	sink, sessionHandle, traceHandle, propsBuf, err := openKernelProcessETW(c, ctx, eventCh)
	if err != nil {
		log.Printf("process collector: ETW unavailable (%v), falling back to polling", err)
		return false, nil
	}

	log.Printf("process collector: real-time ETW monitor active (%s)", etwSessionName)

	// Start async workers so the ProcessTrace callback thread never performs
	// ReadProcessMemory, SHA-256 hashing, or LSA SID lookups synchronously.
	// Registry events run on a dedicated single ordered worker so CreateKey/
	// OpenKey/SetValueKey/CloseKey never race across goroutines.
	const workerCount = 2
	for i := 0; i < workerCount; i++ {
		go sink.runWorker(ctx)
	}
	go sink.runRegistryWorker(ctx)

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
		sink.exited.Store(true)
		if r1 != 0 && ctx.Err() == nil {
			log.Printf("process collector: ProcessTrace exited with code %d", r1)
		}
	}()

	healthy := func() bool {
		return !sink.exited.Load() && sink.received.Load() > 0
	}
	return true, healthy
}

var (
	etwCallbackOnce sync.Once
	etwCallbackPtr  uintptr
	etwActiveMu     sync.RWMutex
	etwActiveSink   *etwSink
)

type etwSink struct {
	collector  *ProcessCollector
	ctx        context.Context
	eventCh    chan<- interface{}
	workCh     chan etwRawEvent
	regWorkCh  chan etwRawEvent
	regKeys    *RegistryKeyTracker
	regDeduper *RegistryEventDeduper
	regDropped atomic.Bool
	received   atomic.Uint64
	dropped    atomic.Uint64
	exited     atomic.Bool
}

func (s *etwSink) runWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-s.workCh:
			switch ev.providerID {
			case kernelProcessProviderID:
				if ev.eventID == eventIDProcessStart {
					s.handleProcessStart(ev)
				}
			case dnsClientProviderID:
				if ev.eventID == eventIDDNSQuery || ev.eventID == eventIDDNSQueryComplete {
					s.handleDNSQuery(ev)
				}
			}
		}
	}
}

func (s *etwSink) runRegistryWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-s.regWorkCh:
			if s.regDropped.Swap(false) {
				s.regKeys.Clear()
			}
			s.handleRegistryEvent(ev)
		}
	}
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
			sink.received.Add(1)

			id := rec.EventHeader.EventDescriptor.Id
			switch rec.EventHeader.ProviderId {
			case kernelProcessProviderID:
				if id != eventIDProcessStart {
					return 0
				}
			case dnsClientProviderID:
				if id != eventIDDNSQuery && id != eventIDDNSQueryComplete {
					return 0
				}
			case kernelRegistryProviderID:
				if id != eventIDRegCreateKey && id != eventIDRegOpenKey &&
					id != eventIDRegSetValueKey && id != eventIDRegDeleteValueKey &&
					id != eventIDRegCloseKey {
					return 0
				}
			default:
				return 0
			}

			var dataCopy []byte
			if rec.UserData != nil && rec.UserDataLength > 0 {
				n := int(rec.UserDataLength)
				if n > maxETWUserDataCopyBytes {
					n = maxETWUserDataCopyBytes
				}
				src := unsafe.Slice((*byte)(rec.UserData), n)
				dataCopy = make([]byte, n)
				copy(dataCopy, src)
			}

			rawEv := etwRawEvent{
				providerID: rec.EventHeader.ProviderId,
				eventID:    id,
				version:    rec.EventHeader.EventDescriptor.Version,
				processID:  rec.EventHeader.ProcessId,
				data:       dataCopy,
			}
			if rec.EventHeader.ProviderId == kernelRegistryProviderID {
				select {
				case sink.regWorkCh <- rawEv:
				default:
					sink.regDropped.Store(true)
					sink.dropped.Add(1)
				}
				return 0
			}
			select {
			case sink.workCh <- rawEv:
			default:
				sink.dropped.Add(1)
			}
			return 0
		})
	})
	return etwCallbackPtr
}

func (s *etwSink) handleProcessStart(ev etwRawEvent) {
	if len(ev.data) == 0 {
		return
	}
	pid, ppid, imageName, ok := ParseKernelProcessStartUserData(ev.version, ev.data)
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

	byPID, fresh := s.collector.recordRealtimeEntry(entry)
	if !fresh {
		return
	}

	data := s.collector.describe(entry, byPID, false)
	select {
	case s.eventCh <- data:
	case <-s.ctx.Done():
	}
}

func (s *etwSink) handleDNSQuery(ev etwRawEvent) {
	if len(ev.data) == 0 {
		return
	}
	qname, ok := ParseDNSClientUserData(ev.data)
	if !ok {
		return
	}
	pid := int(ev.processID)
	if pid == os.Getpid() {
		return
	}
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

func (s *etwSink) handleRegistryEvent(ev etwRawEvent) {
	if len(ev.data) == 0 {
		return
	}
	op, targetPath, emit := ParseKernelRegistryEvent(ev.eventID, int(unsafe.Sizeof(uintptr(0))), ev.data, s.regKeys)
	if !emit {
		return
	}
	pid := int(ev.processID)
	procName, procPath, _ := s.collector.LookupProcess(pid)
	interesting, sev := ShouldEmitRegistryEventForProcess(op, targetPath, procName, procPath)
	if !interesting {
		return
	}
	now := time.Now()
	if s.regDeduper != nil && !s.regDeduper.Allow(op, pid, targetPath, now) {
		return
	}
	select {
	case s.eventCh <- &RegistryData{
		Operation:    op,
		TargetObject: targetPath,
		PID:          pid,
		ProcessName:  procName,
		Severity:     sev,
		Timestamp:    now.Unix(),
	}:
	default:
	}
}

// parseProcessStartUserData extracts ProcessID, ParentProcessID and ImageName
// from Microsoft-Windows-Kernel-Process ProcessStart (ID 1) event payload.
func parseProcessStartUserData(ptr unsafe.Pointer, length uint16) (pid, ppid uint32, image string, ok bool) {
	if ptr == nil || length < 20 {
		return 0, 0, "", false
	}
	buf := unsafe.Slice((*byte)(ptr), length)
	return ParseKernelProcessStartUserData(0, buf)
}

func openKernelProcessETW(c *ProcessCollector, ctx context.Context, eventCh chan<- interface{}) (*etwSink, windows.Handle, windows.Handle, []byte, error) {
	nameUTF16, err := windows.UTF16FromString(etwSessionName)
	if err != nil {
		return nil, 0, 0, nil, err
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
		return nil, 0, 0, nil, fmt.Errorf("StartTraceW failed: error %d", r1)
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
		return nil, 0, 0, nil, fmt.Errorf("EnableTraceEx2 failed: error %d", r1)
	}

	// Best-effort enable DNS-Client and Kernel-Registry providers on the same ETW session.
	if os.Getenv("SENTINEL_ETW_DNS") != "false" {
		if rDNS, _, _ := procEnableTraceEx2.Call(
			uintptr(sessionHandle),
			uintptr(unsafe.Pointer(&dnsClientProviderID)),
			eventControlCodeEnable,
			traceLevelInformational,
			dnsClientKeywordAll,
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
			kernelRegistryKeywordMods,
			0, 0, 0,
		); rReg != 0 {
			log.Printf("process collector: optional Registry ETW provider not enabled (code %d)", rReg)
		}
	}

	sink := &etwSink{
		collector:  c,
		ctx:        ctx,
		eventCh:    eventCh,
		workCh:     make(chan etwRawEvent, 512),
		regWorkCh:  make(chan etwRawEvent, 2048),
		regKeys:    NewRegistryKeyTracker(16384),
		regDeduper: NewRegistryEventDeduper(60*time.Second, 4096),
	}
	etwActiveMu.Lock()
	etwActiveSink = sink
	etwActiveMu.Unlock()

	var logfile eventTraceLogfileW
	logfile.LoggerName = &nameUTF16[0]
	logfile.ProcessTraceMode = processTraceModeRealTime | processTraceModeEventRec
	logfile.EventRecordCallback = getETWCallback()

	traceHandle, _, _ := procOpenTraceW.Call(uintptr(unsafe.Pointer(&logfile)))
	if traceHandle == ^uintptr(0) {
		stopETWSession(sessionHandle, buf)
		return nil, 0, 0, nil, fmt.Errorf("OpenTraceW failed")
	}

	return sink, sessionHandle, windows.Handle(traceHandle), buf, nil
}

func stopETWSession(sessionHandle windows.Handle, buf []byte) {
	if sessionHandle != 0 && len(buf) > 0 {
		_, _, _ = procControlTraceW.Call(uintptr(sessionHandle), 0, uintptr(unsafe.Pointer(&buf[0])), eventTraceControlStop)
	}
}
