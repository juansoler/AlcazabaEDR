package collectors

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func encodeSQLiteVarint(v int64) []byte {
	var u = uint64(v)
	var buf [9]byte
	if u == 0 {
		return []byte{0}
	}
	// Encode up to 8 bytes (7 bits each)
	var parts []byte
	for u > 0 {
		parts = append(parts, byte(u&0x7F))
		u >>= 7
	}
	n := len(parts)
	for i := 0; i < n; i++ {
		b := parts[n-1-i]
		if i < n-1 {
			b |= 0x80
		}
		buf[i] = b
	}
	return buf[:n]
}

func buildSQLiteRecord(cols ...interface{}) []byte {
	var hdr []byte
	var body []byte
	for _, c := range cols {
		switch v := c.(type) {
		case nil:
			hdr = append(hdr, 0)
		case int64:
			if v == 0 {
				hdr = append(hdr, 8)
			} else if v == 1 {
				hdr = append(hdr, 9)
			} else {
				hdr = append(hdr, 4)
				var b [4]byte
				binary.BigEndian.PutUint32(b[:], uint32(int32(v)))
				body = append(body, b[:]...)
			}
		case string:
			st := int64(len(v)*2 + 13)
			hdr = append(hdr, encodeSQLiteVarint(st)...)
			body = append(body, []byte(v)...)
		}
	}
	// Total header size includes the varint of header size itself
	hdrSize := int64(len(hdr) + 1)
	if hdrSize >= 128 {
		hdrSize++
	}
	var out []byte
	out = append(out, encodeSQLiteVarint(hdrSize)...)
	out = append(out, hdr...)
	out = append(out, body...)
	return out
}

func buildLeafPage(pageSize int, hdrOffset int, rows []struct {
	rowID   int64
	payload []byte
}) []byte {
	page := make([]byte, pageSize)
	page[hdrOffset] = pageTypeLeaf
	binary.BigEndian.PutUint16(page[hdrOffset+3:hdrOffset+5], uint16(len(rows)))

	cellEnd := pageSize
	ptrPos := hdrOffset + 8
	for _, r := range rows {
		var cell []byte
		cell = append(cell, encodeSQLiteVarint(int64(len(r.payload)))...)
		cell = append(cell, encodeSQLiteVarint(r.rowID)...)
		cell = append(cell, r.payload...)
		cellEnd -= len(cell)
		copy(page[cellEnd:cellEnd+len(cell)], cell)
		binary.BigEndian.PutUint16(page[ptrPos:ptrPos+2], uint16(cellEnd))
		ptrPos += 2
	}
	binary.BigEndian.PutUint16(page[hdrOffset+5:hdrOffset+7], uint16(cellEnd))
	return page
}

func buildTestChromeHistoryDB(urls []struct {
	id  int64
	url string
}, visits []struct {
	id    int64
	urlID int64
}) []byte {
	const pageSize = 4096

	// Page 1: sqlite_schema
	schemaRows := []struct {
		rowID   int64
		payload []byte
	}{
		{1, buildSQLiteRecord("table", "urls", "urls", int64(2), "CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR)")},
		{2, buildSQLiteRecord("table", "visits", "visits", int64(3), "CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER)")},
	}
	p1 := buildLeafPage(pageSize, 100, schemaRows)
	copy(p1[0:16], []byte(sqliteMagic))
	binary.BigEndian.PutUint16(p1[16:18], uint16(pageSize))

	// Page 2: urls
	var urlRows []struct {
		rowID   int64
		payload []byte
	}
	for _, u := range urls {
		urlRows = append(urlRows, struct {
			rowID   int64
			payload []byte
		}{u.id, buildSQLiteRecord(u.id, u.url)})
	}
	p2 := buildLeafPage(pageSize, 0, urlRows)

	// Page 3: visits
	var visitRows []struct {
		rowID   int64
		payload []byte
	}
	for _, v := range visits {
		visitRows = append(visitRows, struct {
			rowID   int64
			payload []byte
		}{v.id, buildSQLiteRecord(v.id, v.urlID)})
	}
	p3 := buildLeafPage(pageSize, 0, visitRows)

	var out bytes.Buffer
	out.Write(p1)
	out.Write(p2)
	out.Write(p3)
	return out.Bytes()
}

func TestBrowserHistoryMonitor_BaselineAndNewVisits(t *testing.T) {
	tmpDir := t.TempDir()
	histPath := filepath.Join(tmpDir, "History")

	initialDB := buildTestChromeHistoryDB(
		[]struct {
			id  int64
			url string
		}{
			{1, "https://old-history.example/page1"},
		},
		[]struct {
			id    int64
			urlID int64
		}{
			{10, 1},
		},
	)
	if err := os.WriteFile(histPath, initialDB, 0o600); err != nil {
		t.Fatal(err)
	}

	mon := NewBrowserHistoryMonitor()
	mon.discoverFn = func() []browserDBTarget {
		return []browserDBTarget{{Path: histPath, BrowserName: "chrome.exe"}}
	}

	ch := make(chan interface{}, 16)
	// 1. Baseline poll seeds lastVisitID=10 and emits nothing
	mon.pollOnce(context.Background(), ch)
	if len(ch) != 0 {
		t.Fatalf("expected 0 events on baseline, got %d", len(ch))
	}

	// 2. Append a new malicious URL visit (visit id=11 -> url id=2)
	updatedDB := buildTestChromeHistoryDB(
		[]struct {
			id  int64
			url string
		}{
			{1, "https://old-history.example/page1"},
			{2, "https://testsafebrowsing.appspot.com/s/phishing.html"},
		},
		[]struct {
			id    int64
			urlID int64
		}{
			{10, 1},
			{11, 2},
		},
	)
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(histPath, updatedDB, 0o600); err != nil {
		t.Fatal(err)
	}

	mon.pollOnce(context.Background(), ch)
	if len(ch) != 1 {
		t.Fatalf("expected 1 new URLAccessData event, got %d", len(ch))
	}
	item := (<-ch).(*URLAccessData)
	if item.URL != "https://testsafebrowsing.appspot.com/s/phishing.html" || item.ProcessName != "chrome.exe" || item.Source != "browser_history" {
		t.Fatalf("unexpected URLAccessData: %+v", item)
	}
}

func TestSQLiteWAL_OverlayReadsCommittedFrames(t *testing.T) {
	baseDB := buildTestChromeHistoryDB(
		[]struct {
			id  int64
			url string
		}{{1, "https://base.example/1"}},
		[]struct {
			id    int64
			urlID int64
		}{{1, 1}},
	)
	// Build a WAL containing updated page 2 and page 3
	updatedDB := buildTestChromeHistoryDB(
		[]struct {
			id  int64
			url string
		}{{1, "https://base.example/1"}, {2, "https://wal-evil.example/drop"}},
		[]struct {
			id    int64
			urlID int64
		}{{1, 1}, {2, 2}},
	)

	var wal bytes.Buffer
	var walHdr [32]byte
	binary.BigEndian.PutUint32(walHdr[0:4], walMagicLE)
	binary.BigEndian.PutUint32(walHdr[8:12], 4096)
	binary.BigEndian.PutUint32(walHdr[16:20], 0x11223344)
	binary.BigEndian.PutUint32(walHdr[20:24], 0x55667788)
	wal.Write(walHdr[:])

	writeFrame := func(pgNum uint32, commitSize uint32, pgData []byte) {
		var fh [24]byte
		binary.BigEndian.PutUint32(fh[0:4], pgNum)
		binary.BigEndian.PutUint32(fh[4:8], commitSize)
		binary.BigEndian.PutUint32(fh[8:12], 0x11223344)
		binary.BigEndian.PutUint32(fh[12:16], 0x55667788)
		wal.Write(fh[:])
		wal.Write(pgData)
	}
	writeFrame(2, 0, updatedDB[4096:8192])
	writeFrame(3, 3, updatedDB[8192:12288])

	maxID, urls, err := ReadLatestBrowserVisits(bytes.NewReader(baseDB), int64(len(baseDB)), wal.Bytes(), 1, false)
	if err != nil {
		t.Fatalf("ReadLatestBrowserVisits with WAL: %v", err)
	}
	if maxID != 2 || len(urls) != 1 || urls[0] != "https://wal-evil.example/drop" {
		t.Fatalf("unexpected WAL result: maxID=%d urls=%v", maxID, urls)
	}
}

func TestBrowserHistoryMonitor_DetectsInPlaceChangeCounterWithSameMtime(t *testing.T) {
	dir := t.TempDir()
	histPath := filepath.Join(dir, "History")

	initialDB := buildTestChromeHistoryDB(
		[]struct {
			id  int64
			url string
		}{{1, "https://old-history.example/page1"}},
		[]struct {
			id    int64
			urlID int64
		}{{10, 1}},
	)
	binary.BigEndian.PutUint32(initialDB[24:28], 1)
	if err := os.WriteFile(histPath, initialDB, 0o600); err != nil {
		t.Fatal(err)
	}
	fixedTime := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if err := os.Chtimes(histPath, fixedTime, fixedTime); err != nil {
		t.Fatal(err)
	}

	mon := NewBrowserHistoryMonitor()
	mon.discoverFn = func() []browserDBTarget {
		return []browserDBTarget{{Path: histPath, BrowserName: "chrome.exe"}}
	}

	ch := make(chan interface{}, 16)
	mon.pollOnce(context.Background(), ch)
	if len(ch) != 0 {
		t.Fatalf("expected 0 events on baseline, got %d", len(ch))
	}

	updatedDB := buildTestChromeHistoryDB(
		[]struct {
			id  int64
			url string
		}{
			{1, "https://old-history.example/page1"},
			{2, "https://testsafebrowsing.appspot.com/s/phishing.html"},
		},
		[]struct {
			id    int64
			urlID int64
		}{
			{10, 1},
			{11, 2},
		},
	)
	binary.BigEndian.PutUint32(updatedDB[24:28], 2)
	if len(updatedDB) != len(initialDB) {
		t.Fatalf("expected identical DB byte length, got %d vs %d", len(updatedDB), len(initialDB))
	}
	if err := os.WriteFile(histPath, updatedDB, 0o600); err != nil {
		t.Fatal(err)
	}
	// Restore the exact same ModTime to simulate NTFS cached stat metadata while Chrome holds History open.
	if err := os.Chtimes(histPath, fixedTime, fixedTime); err != nil {
		t.Fatal(err)
	}

	mon.pollOnce(context.Background(), ch)
	if len(ch) != 1 {
		t.Fatalf("expected 1 new URLAccessData event despite identical size/mtime, got %d", len(ch))
	}
	item := (<-ch).(*URLAccessData)
	if item.URL != "https://testsafebrowsing.appspot.com/s/phishing.html" || item.Source != "browser_history" {
		t.Fatalf("unexpected URLAccessData: %+v", item)
	}
}

func TestBrowserHistoryMonitor_DetectsNewURLTableRowWithoutVisit(t *testing.T) {
	dir := t.TempDir()
	histPath := filepath.Join(dir, "History")

	initialDB := buildTestChromeHistoryDB(
		[]struct {
			id  int64
			url string
		}{{1, "https://old-history.example/page1"}},
		[]struct {
			id    int64
			urlID int64
		}{{10, 1}},
	)
	binary.BigEndian.PutUint32(initialDB[24:28], 1)
	if err := os.WriteFile(histPath, initialDB, 0o600); err != nil {
		t.Fatal(err)
	}

	mon := NewBrowserHistoryMonitor()
	mon.discoverFn = func() []browserDBTarget {
		return []browserDBTarget{{Path: histPath, BrowserName: "chrome.exe"}}
	}

	ch := make(chan interface{}, 16)
	mon.pollOnce(context.Background(), ch)
	if len(ch) != 0 {
		t.Fatalf("expected 0 events on baseline, got %d", len(ch))
	}

	// Add a new row in `urls` without adding a row in `visits`.
	updatedDB := buildTestChromeHistoryDB(
		[]struct {
			id  int64
			url string
		}{
			{1, "https://old-history.example/page1"},
			{2, "https://testsafebrowsing.appspot.com/s/phishing.html"},
		},
		[]struct {
			id    int64
			urlID int64
		}{{10, 1}},
	)
	binary.BigEndian.PutUint32(updatedDB[24:28], 2)
	if err := os.WriteFile(histPath, updatedDB, 0o600); err != nil {
		t.Fatal(err)
	}

	mon.pollOnce(context.Background(), ch)
	if len(ch) != 1 {
		t.Fatalf("expected 1 new URLAccessData event from urls table, got %d", len(ch))
	}
	item := (<-ch).(*URLAccessData)
	if item.URL != "https://testsafebrowsing.appspot.com/s/phishing.html" || item.Source != "browser_history" {
		t.Fatalf("unexpected URLAccessData: %+v", item)
	}
}

func TestBrowserHistoryMonitor_ChromiumNetworkPersistentState(t *testing.T) {
	dir := t.TempDir()
	histPath := filepath.Join(dir, "History")
	netDir := filepath.Join(dir, "Network")
	if err := os.MkdirAll(netDir, 0o755); err != nil {
		t.Fatal(err)
	}
	netStatePath := filepath.Join(netDir, "Network Persistent State")

	initialDB := buildTestChromeHistoryDB(
		[]struct {
			id  int64
			url string
		}{{1, "https://old-history.example/page1"}},
		[]struct {
			id    int64
			urlID int64
		}{{10, 1}},
	)
	if err := os.WriteFile(histPath, initialDB, 0o600); err != nil {
		t.Fatal(err)
	}

	initialNet := `{"net":{"http_server_properties":{"servers":[{"server":"https://google.com:443"}]}}}`
	if err := os.WriteFile(netStatePath, []byte(initialNet), 0o600); err != nil {
		t.Fatal(err)
	}

	mon := NewBrowserHistoryMonitor()
	mon.discoverFn = func() []browserDBTarget {
		return []browserDBTarget{{Path: histPath, BrowserName: "chrome.exe"}}
	}

	ch := make(chan interface{}, 16)
	mon.pollOnce(context.Background(), ch)
	if len(ch) != 0 {
		t.Fatalf("expected 0 events on baseline, got %d", len(ch))
	}

	time.Sleep(20 * time.Millisecond)
	updatedNet := `{"net":{"http_server_properties":{"servers":[{"server":"https://google.com:443"},{"server":"https://testsafebrowsing.appspot.com:443"}]}}}`
	if err := os.WriteFile(netStatePath, []byte(updatedNet), 0o600); err != nil {
		t.Fatal(err)
	}

	mon.pollOnce(context.Background(), ch)
	if len(ch) != 1 {
		t.Fatalf("expected 1 URLAccessData event from Network Persistent State, got %d", len(ch))
	}
	item := (<-ch).(*URLAccessData)
	if item.Domain != "testsafebrowsing.appspot.com" || item.Source != "browser_network_state" || item.ProcessName != "chrome.exe" {
		t.Fatalf("unexpected URLAccessData: %+v", item)
	}
}
