//go:build windows

package collectors

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wevtapi       = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtQuery  = wevtapi.NewProc("EvtQuery")
	procEvtNext   = wevtapi.NewProc("EvtNext")
	procEvtRender = wevtapi.NewProc("EvtRender")
	procEvtClose  = wevtapi.NewProc("EvtClose")
)

const (
	evtQueryChannelPath       = 0x1
	evtQueryReverseDirection  = 0x200
	evtQueryForwardDirection  = 0x100
	evtRenderEventXML         = 1
	winlogMaxEventsPerChannel = 128
	errorNoMoreItems          = 259
)

// WinlogCollector reads Windows Event Log channels (Sysmon, PowerShell 4104,
// Security 4688) using wevtapi.dll with persistent Winlogbeat-style bookmarks.
type WinlogCollector struct {
	channels  []string
	interval  time.Duration
	bookmarks *BookmarkStore
	warned    map[string]bool
}

// NewWinlogCollector creates a Windows Event Log collector storing bookmarks under stateDir.
func NewWinlogCollector(stateDir string) *WinlogCollector {
	channels := []string{
		"Microsoft-Windows-Sysmon/Operational",
		"Microsoft-Windows-PowerShell/Operational",
		"PowerShellCore/Operational",
		"Security",
	}
	if custom := strings.TrimSpace(os.Getenv("SENTINEL_WINLOG_CHANNELS")); custom != "" {
		var list []string
		for _, ch := range strings.Split(custom, ",") {
			if ch = strings.TrimSpace(ch); ch != "" {
				list = append(list, ch)
			}
		}
		if len(list) > 0 {
			channels = list
		}
	}
	bookmarkPath := ""
	if stateDir != "" {
		bookmarkPath = filepath.Join(stateDir, "winlog_bookmarks.json")
	}
	return &WinlogCollector{
		channels:  channels,
		interval:  envDuration("SENTINEL_WINLOG_INTERVAL", 3*time.Second),
		bookmarks: NewBookmarkStore(bookmarkPath),
		warned:    make(map[string]bool),
	}
}

// Start polls configured Windows Event Log channels until ctx is cancelled.
func (w *WinlogCollector) Start(ctx context.Context, eventCh chan<- interface{}) {
	if eventCh == nil || strings.EqualFold(os.Getenv("SENTINEL_WINLOG_ENABLED"), "false") {
		return
	}

	// Seed initial bookmarks at the latest EventRecordID so historical logs are not replayed.
	for _, ch := range w.channels {
		if w.bookmarks.Get(ch) == 0 {
			w.seedChannelBookmark(ch)
		}
	}
	_ = w.bookmarks.Save()

	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			_ = w.bookmarks.Save()
			return
		case <-ticker.C:
			advanced := false
			for _, ch := range w.channels {
				if w.pollChannel(ctx, ch, eventCh) {
					advanced = true
				}
			}
			if advanced {
				_ = w.bookmarks.Save()
			}
		}
	}
}

func (w *WinlogCollector) seedChannelBookmark(channel string) {
	hQuery, err := evtQuery(channel, "*", evtQueryChannelPath|evtQueryReverseDirection)
	if err != nil {
		w.warnOnce(channel, err)
		return
	}
	defer evtClose(hQuery)

	events, err := evtNext(hQuery, 1)
	if err != nil || len(events) == 0 {
		return
	}
	defer evtClose(events[0])

	rawXML, err := evtRenderXML(events[0])
	if err != nil {
		return
	}
	if _, recID, _, _ := ParseWindowsEventXML(rawXML); recID > 0 {
		w.bookmarks.Set(channel, recID)
	}
}

func (w *WinlogCollector) pollChannel(ctx context.Context, channel string, eventCh chan<- interface{}) bool {
	lastID := w.bookmarks.Get(channel)
	xpath := "*"
	if lastID > 0 {
		xpath = fmt.Sprintf("*[System[(EventRecordID > %d)]]", lastID)
	}

	hQuery, err := evtQuery(channel, xpath, evtQueryChannelPath|evtQueryForwardDirection)
	if err != nil {
		w.warnOnce(channel, err)
		return false
	}
	defer evtClose(hQuery)

	events, err := evtNext(hQuery, winlogMaxEventsPerChannel)
	if err != nil && len(events) == 0 {
		return false
	}

	advanced := false
	for _, hEvent := range events {
		rawXML, rErr := evtRenderXML(hEvent)
		evtClose(hEvent)
		if rErr != nil {
			continue
		}
		_, recID, item, ok := ParseWindowsEventXML(rawXML)
		if recID > lastID {
			w.bookmarks.Set(channel, recID)
			lastID = recID
			advanced = true
		}
		if !ok || item == nil {
			continue
		}
		select {
		case eventCh <- item:
		case <-ctx.Done():
			return advanced
		}
	}
	return advanced
}

func (w *WinlogCollector) warnOnce(channel string, err error) {
	if w.warned[channel] {
		return
	}
	w.warned[channel] = true
	log.Printf("winlog collector: skipping channel %q (%v)", channel, err)
}

func evtQuery(channel, xpath string, flags uint32) (windows.Handle, error) {
	chPtr, err := windows.UTF16PtrFromString(channel)
	if err != nil {
		return 0, err
	}
	qPtr, err := windows.UTF16PtrFromString(xpath)
	if err != nil {
		return 0, err
	}
	r1, _, callErr := procEvtQuery.Call(0, uintptr(unsafe.Pointer(chPtr)), uintptr(unsafe.Pointer(qPtr)), uintptr(flags))
	if r1 == 0 {
		return 0, callErr
	}
	return windows.Handle(r1), nil
}

func evtNext(hQuery windows.Handle, batchSize int) ([]windows.Handle, error) {
	handles := make([]windows.Handle, batchSize)
	var returned uint32
	r1, _, callErr := procEvtNext.Call(
		uintptr(hQuery),
		uintptr(batchSize),
		uintptr(unsafe.Pointer(&handles[0])),
		1000,
		0,
		uintptr(unsafe.Pointer(&returned)),
	)
	if r1 == 0 {
		if callErr == windows.Errno(errorNoMoreItems) {
			return nil, nil
		}
		return nil, callErr
	}
	return handles[:returned], nil
}

func evtRenderXML(hEvent windows.Handle) (string, error) {
	var bufUsed, propCount uint32
	r1, _, callErr := procEvtRender.Call(0, uintptr(hEvent), evtRenderEventXML, 0, 0, uintptr(unsafe.Pointer(&bufUsed)), uintptr(unsafe.Pointer(&propCount)))
	if r1 == 0 && callErr != windows.Errno(errorInsufficientBuffer) {
		return "", callErr
	}
	if bufUsed == 0 || bufUsed > 1<<20 {
		return "", fmt.Errorf("invalid rendered buffer size %d", bufUsed)
	}
	buf := make([]uint16, bufUsed/2+1)
	r1, _, callErr = procEvtRender.Call(
		0,
		uintptr(hEvent),
		evtRenderEventXML,
		uintptr(len(buf)*2),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bufUsed)),
		uintptr(unsafe.Pointer(&propCount)),
	)
	if r1 == 0 {
		return "", callErr
	}
	return windows.UTF16ToString(buf), nil
}

func evtClose(h windows.Handle) {
	if h != 0 {
		_, _, _ = procEvtClose.Call(uintptr(h))
	}
}
