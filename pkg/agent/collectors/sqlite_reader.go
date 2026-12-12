package collectors

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

const (
	sqliteMagic      = "SQLite format 3\x00"
	walMagicLE       = 0x377f0682
	walMagicBE       = 0x377f0683
	pageTypeInterior = 0x05
	pageTypeLeaf     = 0x0D
)

type sqliteValue struct {
	isNull bool
	intVal int64
	strVal string
}

type sqliteRow struct {
	rowID  int64
	values []sqliteValue
}

type sqliteDB struct {
	r             io.ReaderAt
	size          int64
	pageSize      int
	reservedBytes int
	walPages      map[uint32][]byte
}

// ReadSQLiteChangeCounter reads the SQLite header file change counter and
// version-valid-for fields directly from offset 0.
func ReadSQLiteChangeCounter(r io.ReaderAt) (changeCounter uint32, versionValidFor uint32, err error) {
	if r == nil {
		return 0, 0, errors.New("sqlite: nil reader")
	}
	var hdr [100]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return 0, 0, err
	}
	if string(hdr[:16]) != sqliteMagic {
		return 0, 0, errors.New("sqlite: invalid header magic")
	}
	return binary.BigEndian.Uint32(hdr[24:28]), binary.BigEndian.Uint32(hdr[92:96]), nil
}

func openSQLiteDB(r io.ReaderAt, size int64, walBytes []byte) (*sqliteDB, error) {
	if r == nil || size < 100 {
		return nil, errors.New("sqlite: file too small")
	}
	var hdr [100]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if string(hdr[:16]) != sqliteMagic {
		return nil, errors.New("sqlite: invalid header magic")
	}
	pageSize := int(binary.BigEndian.Uint16(hdr[16:18]))
	if pageSize == 1 {
		pageSize = 65536
	}
	if pageSize < 512 || (pageSize&(pageSize-1)) != 0 {
		return nil, fmt.Errorf("sqlite: invalid page size %d", pageSize)
	}

	db := &sqliteDB{
		r:             r,
		size:          size,
		pageSize:      pageSize,
		reservedBytes: int(hdr[20]),
	}
	if len(walBytes) >= 32 {
		db.walPages = parseSQLiteWAL(walBytes, pageSize)
	}
	return db, nil
}

func parseSQLiteWAL(wal []byte, dbPageSize int) map[uint32][]byte {
	magic := binary.BigEndian.Uint32(wal[0:4])
	if magic != walMagicLE && magic != walMagicBE {
		return nil
	}
	walPageSize := int(binary.BigEndian.Uint32(wal[8:12]))
	if walPageSize != dbPageSize {
		return nil
	}
	salt1 := binary.BigEndian.Uint32(wal[16:20])
	salt2 := binary.BigEndian.Uint32(wal[20:24])

	pages := make(map[uint32][]byte)
	var commitPages map[uint32][]byte
	frameSize := 24 + walPageSize

	for off := 32; off+frameSize <= len(wal); off += frameSize {
		fh := wal[off : off+24]
		if binary.BigEndian.Uint32(fh[8:12]) != salt1 || binary.BigEndian.Uint32(fh[12:16]) != salt2 {
			break
		}
		pgNum := binary.BigEndian.Uint32(fh[0:4])
		if pgNum == 0 {
			break
		}
		commitPagesCount := binary.BigEndian.Uint32(fh[4:8])
		if commitPages == nil {
			commitPages = make(map[uint32][]byte)
		}
		pgCopy := make([]byte, walPageSize)
		copy(pgCopy, wal[off+24:off+frameSize])
		commitPages[pgNum] = pgCopy
		if commitPagesCount > 0 {
			for k, v := range commitPages {
				pages[k] = v
			}
			commitPages = nil
		}
	}
	return pages
}

func (db *sqliteDB) readPage(pageNum uint32) ([]byte, error) {
	if pageNum == 0 {
		return nil, errors.New("sqlite: page 0 invalid")
	}
	if db.walPages != nil {
		if p, ok := db.walPages[pageNum]; ok {
			return p, nil
		}
	}
	off := int64(pageNum-1) * int64(db.pageSize)
	if off < 0 || off+int64(db.pageSize) > db.size {
		return nil, fmt.Errorf("sqlite: page %d out of bounds", pageNum)
	}
	buf := make([]byte, db.pageSize)
	if _, err := db.r.ReadAt(buf, off); err != nil {
		return nil, err
	}
	return buf, nil
}

func (db *sqliteDB) findTableRoots(names ...string) (map[string]uint32, error) {
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[strings.ToLower(n)] = true
	}
	rows, err := db.readAllRows(1, 0, 4096)
	if err != nil {
		return nil, err
	}
	roots := make(map[string]uint32)
	for _, row := range rows {
		if len(row.values) < 4 {
			continue
		}
		objType := strings.ToLower(row.values[0].strVal)
		tblName := strings.ToLower(row.values[1].strVal)
		rootPg := uint32(row.values[3].intVal)
		if objType == "table" && want[tblName] && rootPg > 0 {
			roots[tblName] = rootPg
		}
	}
	return roots, nil
}

func (db *sqliteDB) readAllRows(pageNum uint32, depth int, maxRows int) ([]sqliteRow, error) {
	if depth > 16 {
		return nil, errors.New("sqlite: max B-tree depth exceeded")
	}
	page, err := db.readPage(pageNum)
	if err != nil {
		return nil, err
	}
	hdrOff := 0
	if pageNum == 1 {
		hdrOff = 100
	}
	if hdrOff+8 > len(page) {
		return nil, errors.New("sqlite: truncated page header")
	}
	pType := page[hdrOff]
	cellCount := int(binary.BigEndian.Uint16(page[hdrOff+3 : hdrOff+5]))

	switch pType {
	case pageTypeLeaf:
		ptrStart := hdrOff + 8
		var out []sqliteRow
		for i := 0; i < cellCount && len(out) < maxRows; i++ {
			if ptrStart+i*2+2 > len(page) {
				break
			}
			cellOff := int(binary.BigEndian.Uint16(page[ptrStart+i*2 : ptrStart+i*2+2]))
			if row, ok := db.parseLeafCell(page, pageNum == 1, cellOff); ok {
				out = append(out, row)
			}
		}
		return out, nil

	case pageTypeInterior:
		if hdrOff+12 > len(page) {
			return nil, errors.New("sqlite: truncated interior header")
		}
		rightMost := binary.BigEndian.Uint32(page[hdrOff+8 : hdrOff+12])
		ptrStart := hdrOff + 12
		var out []sqliteRow
		for i := 0; i < cellCount && len(out) < maxRows; i++ {
			if ptrStart+i*2+2 > len(page) {
				break
			}
			cellOff := int(binary.BigEndian.Uint16(page[ptrStart+i*2 : ptrStart+i*2+2]))
			if cellOff+4 > len(page) {
				continue
			}
			childPg := binary.BigEndian.Uint32(page[cellOff : cellOff+4])
			sub, err := db.readAllRows(childPg, depth+1, maxRows-len(out))
			if err == nil {
				out = append(out, sub...)
			}
		}
		if len(out) < maxRows && rightMost > 0 {
			sub, err := db.readAllRows(rightMost, depth+1, maxRows-len(out))
			if err == nil {
				out = append(out, sub...)
			}
		}
		return out, nil
	}
	return nil, nil
}

// ReadRightmostRows descends only the rightmost branch of the B-tree (and the
// preceding child if needed to satisfy maxRows), reading only a handful of pages.
func (db *sqliteDB) ReadRightmostRows(rootPage uint32, maxRows int) ([]sqliteRow, error) {
	return db.readRightmost(rootPage, 0, maxRows)
}

func (db *sqliteDB) readRightmost(pageNum uint32, depth int, maxRows int) ([]sqliteRow, error) {
	if depth > 16 || maxRows <= 0 {
		return nil, nil
	}
	page, err := db.readPage(pageNum)
	if err != nil {
		return nil, err
	}
	hdrOff := 0
	if pageNum == 1 {
		hdrOff = 100
	}
	if hdrOff+8 > len(page) {
		return nil, errors.New("sqlite: truncated page header")
	}
	pType := page[hdrOff]
	cellCount := int(binary.BigEndian.Uint16(page[hdrOff+3 : hdrOff+5]))

	switch pType {
	case pageTypeLeaf:
		ptrStart := hdrOff + 8
		startIdx := 0
		if cellCount > maxRows {
			startIdx = cellCount - maxRows
		}
		out := make([]sqliteRow, 0, cellCount-startIdx)
		for i := startIdx; i < cellCount; i++ {
			if ptrStart+i*2+2 > len(page) {
				break
			}
			cellOff := int(binary.BigEndian.Uint16(page[ptrStart+i*2 : ptrStart+i*2+2]))
			if row, ok := db.parseLeafCell(page, pageNum == 1, cellOff); ok {
				out = append(out, row)
			}
		}
		return out, nil

	case pageTypeInterior:
		if hdrOff+12 > len(page) {
			return nil, errors.New("sqlite: truncated interior header")
		}
		rightMost := binary.BigEndian.Uint32(page[hdrOff+8 : hdrOff+12])
		ptrStart := hdrOff + 12

		var out []sqliteRow
		if rightMost > 0 {
			sub, err := db.readRightmost(rightMost, depth+1, maxRows)
			if err == nil {
				out = append(out, sub...)
			}
		}
		for i := cellCount - 1; i >= 0 && len(out) < maxRows; i-- {
			if ptrStart+i*2+2 > len(page) {
				break
			}
			cellOff := int(binary.BigEndian.Uint16(page[ptrStart+i*2 : ptrStart+i*2+2]))
			if cellOff+4 > len(page) {
				continue
			}
			childPg := binary.BigEndian.Uint32(page[cellOff : cellOff+4])
			need := maxRows - len(out)
			sub, err := db.readRightmost(childPg, depth+1, need)
			if err == nil && len(sub) > 0 {
				out = append(sub, out...)
			}
		}
		return out, nil
	}
	return nil, nil
}

// LookupRowByID performs an O(log N) B-tree search for a specific rowid.
func (db *sqliteDB) LookupRowByID(rootPage uint32, targetRowID int64) (*sqliteRow, bool) {
	return db.lookupByID(rootPage, targetRowID, 0)
}

func (db *sqliteDB) lookupByID(pageNum uint32, target int64, depth int) (*sqliteRow, bool) {
	if depth > 16 || pageNum == 0 {
		return nil, false
	}
	page, err := db.readPage(pageNum)
	if err != nil {
		return nil, false
	}
	hdrOff := 0
	if pageNum == 1 {
		hdrOff = 100
	}
	if hdrOff+8 > len(page) {
		return nil, false
	}
	pType := page[hdrOff]
	cellCount := int(binary.BigEndian.Uint16(page[hdrOff+3 : hdrOff+5]))

	switch pType {
	case pageTypeLeaf:
		ptrStart := hdrOff + 8
		lo, hi := 0, cellCount-1
		for lo <= hi {
			mid := (lo + hi) / 2
			if ptrStart+mid*2+2 > len(page) {
				return nil, false
			}
			cellOff := int(binary.BigEndian.Uint16(page[ptrStart+mid*2 : ptrStart+mid*2+2]))
			if cellOff >= len(page) {
				return nil, false
			}
			_, n1 := readSQLiteVarint(page[cellOff:])
			if n1 <= 0 || cellOff+n1 >= len(page) {
				return nil, false
			}
			rid, n2 := readSQLiteVarint(page[cellOff+n1:])
			if n2 <= 0 {
				return nil, false
			}
			if rid == target {
				if row, ok := db.parseLeafCell(page, pageNum == 1, cellOff); ok {
					return &row, true
				}
				return nil, false
			}
			if rid < target {
				lo = mid + 1
			} else {
				hi = mid - 1
			}
		}
		return nil, false

	case pageTypeInterior:
		if hdrOff+12 > len(page) {
			return nil, false
		}
		rightMost := binary.BigEndian.Uint32(page[hdrOff+8 : hdrOff+12])
		ptrStart := hdrOff + 12

		lo, hi := 0, cellCount
		for lo < hi {
			mid := (lo + hi) / 2
			if ptrStart+mid*2+2 > len(page) {
				return nil, false
			}
			cellOff := int(binary.BigEndian.Uint16(page[ptrStart+mid*2 : ptrStart+mid*2+2]))
			if cellOff+4 >= len(page) {
				return nil, false
			}
			key, n := readSQLiteVarint(page[cellOff+4:])
			if n <= 0 {
				return nil, false
			}
			if target <= key {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		if lo < cellCount {
			cellOff := int(binary.BigEndian.Uint16(page[ptrStart+lo*2 : ptrStart+lo*2+2]))
			if cellOff+4 <= len(page) {
				childPg := binary.BigEndian.Uint32(page[cellOff : cellOff+4])
				return db.lookupByID(childPg, target, depth+1)
			}
		}
		if rightMost > 0 {
			return db.lookupByID(rightMost, target, depth+1)
		}
	}
	return nil, false
}

func (db *sqliteDB) parseLeafCell(page []byte, isPageOne bool, cellOff int) (sqliteRow, bool) {
	if cellOff < 0 || cellOff >= len(page) {
		return sqliteRow{}, false
	}
	payloadLen, n1 := readSQLiteVarint(page[cellOff:])
	if n1 <= 0 || payloadLen <= 0 {
		return sqliteRow{}, false
	}
	pos := cellOff + n1
	if pos >= len(page) {
		return sqliteRow{}, false
	}
	rowID, n2 := readSQLiteVarint(page[pos:])
	if n2 <= 0 {
		return sqliteRow{}, false
	}
	pos += n2

	usable := db.pageSize - db.reservedBytes
	if usable < 480 {
		usable = db.pageSize
	}
	maxLocal := usable - 35
	minLocal := ((usable - 12) * 32 / 255) - 23
	inlineLen := int(payloadLen)
	hasOverflow := false
	if inlineLen > maxLocal {
		k := minLocal + (inlineLen-minLocal)%(usable-4)
		if k <= maxLocal {
			inlineLen = k
		} else {
			inlineLen = minLocal
		}
		hasOverflow = true
	}

	if pos+inlineLen > len(page) {
		return sqliteRow{}, false
	}
	payload := make([]byte, 0, min(int(payloadLen), 64*1024))
	payload = append(payload, page[pos:pos+inlineLen]...)

	if hasOverflow && pos+inlineLen+4 <= len(page) {
		ovPg := binary.BigEndian.Uint32(page[pos+inlineLen : pos+inlineLen+4])
		for steps := 0; ovPg > 0 && len(payload) < int(payloadLen) && steps < 16; steps++ {
			ovData, err := db.readPage(ovPg)
			if err != nil || len(ovData) < 4 {
				break
			}
			nextPg := binary.BigEndian.Uint32(ovData[:4])
			need := int(payloadLen) - len(payload)
			take := min(need, len(ovData)-4)
			payload = append(payload, ovData[4:4+take]...)
			ovPg = nextPg
		}
	}

	vals, ok := decodeSQLiteRecord(payload)
	if !ok {
		return sqliteRow{}, false
	}
	return sqliteRow{rowID: rowID, values: vals}, true
}

func decodeSQLiteRecord(payload []byte) ([]sqliteValue, bool) {
	if len(payload) == 0 {
		return nil, false
	}
	hdrSize, n := readSQLiteVarint(payload)
	if n <= 0 || int(hdrSize) > len(payload) || hdrSize < int64(n) {
		return nil, false
	}
	var serialTypes []int64
	pos := n
	for pos < int(hdrSize) {
		st, sn := readSQLiteVarint(payload[pos:])
		if sn <= 0 {
			return nil, false
		}
		serialTypes = append(serialTypes, st)
		pos += sn
	}

	bodyPos := int(hdrSize)
	vals := make([]sqliteValue, len(serialTypes))
	for i, st := range serialTypes {
		switch {
		case st == 0:
			vals[i].isNull = true
		case st == 1:
			if bodyPos+1 > len(payload) {
				return vals, true
			}
			vals[i].intVal = int64(int8(payload[bodyPos]))
			bodyPos++
		case st == 2:
			if bodyPos+2 > len(payload) {
				return vals, true
			}
			vals[i].intVal = int64(int16(binary.BigEndian.Uint16(payload[bodyPos : bodyPos+2])))
			bodyPos += 2
		case st == 3:
			if bodyPos+3 > len(payload) {
				return vals, true
			}
			v := int32(payload[bodyPos])<<16 | int32(payload[bodyPos+1])<<8 | int32(payload[bodyPos+2])
			if v&0x800000 != 0 {
				v |= ^0xFFFFFF
			}
			vals[i].intVal = int64(v)
			bodyPos += 3
		case st == 4:
			if bodyPos+4 > len(payload) {
				return vals, true
			}
			vals[i].intVal = int64(int32(binary.BigEndian.Uint32(payload[bodyPos : bodyPos+4])))
			bodyPos += 4
		case st == 5:
			if bodyPos+6 > len(payload) {
				return vals, true
			}
			var u uint64
			for b := 0; b < 6; b++ {
				u = (u << 8) | uint64(payload[bodyPos+b])
			}
			if u&0x800000000000 != 0 {
				u |= 0xFFFF000000000000
			}
			vals[i].intVal = int64(u)
			bodyPos += 6
		case st == 6:
			if bodyPos+8 > len(payload) {
				return vals, true
			}
			vals[i].intVal = int64(binary.BigEndian.Uint64(payload[bodyPos : bodyPos+8]))
			bodyPos += 8
		case st == 7:
			if bodyPos+8 > len(payload) {
				return vals, true
			}
			_ = math.Float64frombits(binary.BigEndian.Uint64(payload[bodyPos : bodyPos+8]))
			bodyPos += 8
		case st == 8:
			vals[i].intVal = 0
		case st == 9:
			vals[i].intVal = 1
		case st >= 12 && st%2 == 0:
			sz := int((st - 12) / 2)
			if bodyPos+sz > len(payload) {
				return vals, true
			}
			bodyPos += sz
		case st >= 13 && st%2 == 1:
			sz := int((st - 13) / 2)
			if bodyPos+sz > len(payload) {
				return vals, true
			}
			vals[i].strVal = string(bytes.Clone(payload[bodyPos : bodyPos+sz]))
			bodyPos += sz
		}
	}
	return vals, true
}

func readSQLiteVarint(b []byte) (int64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	var v uint64
	for i := 0; i < 8 && i < len(b); i++ {
		v = (v << 7) | uint64(b[i]&0x7F)
		if b[i]&0x80 == 0 {
			return int64(v), i + 1
		}
	}
	if len(b) < 9 {
		return 0, 0
	}
	v = (v << 8) | uint64(b[8])
	return int64(v), 9
}

// ReadLatestBrowserVisits reads newly added visits from a Chromium History or Firefox places.sqlite DB.
// When lastVisitID == 0, it seeds the current maximum visit ID and returns no URLs (baseline mode).
func ReadLatestBrowserVisits(r io.ReaderAt, size int64, walBytes []byte, lastVisitID int64, isFirefox bool) (int64, []string, error) {
	urlBaseline := int64(math.MaxInt64)
	if lastVisitID == 0 {
		urlBaseline = 0
	}
	maxVisitID, _, urls, err := ReadLatestBrowserActivity(r, size, walBytes, lastVisitID, urlBaseline, isFirefox)
	return maxVisitID, urls, err
}

// ReadLatestBrowserActivity reads newly added visits and newly added url rows from a
// Chromium History or Firefox places.sqlite DB. When both lastVisitID == 0 and lastURLID == 0,
// it seeds both maximum row IDs and returns no URLs (baseline mode).
func ReadLatestBrowserActivity(r io.ReaderAt, size int64, walBytes []byte, lastVisitID int64, lastURLID int64, isFirefox bool) (int64, int64, []string, error) {
	db, err := openSQLiteDB(r, size, walBytes)
	if err != nil {
		return lastVisitID, lastURLID, nil, err
	}

	visitsTable := "visits"
	urlsTable := "urls"
	if isFirefox {
		visitsTable = "moz_historyvisits"
		urlsTable = "moz_places"
	}
	roots, err := db.findTableRoots(visitsTable, urlsTable)
	if err != nil {
		return lastVisitID, lastURLID, nil, err
	}
	visitsRoot := roots[visitsTable]
	urlsRoot := roots[urlsTable]
	if visitsRoot == 0 || urlsRoot == 0 {
		return lastVisitID, lastURLID, nil, fmt.Errorf("sqlite: missing tables %s/%s", visitsTable, urlsTable)
	}

	visitRows, err := db.ReadRightmostRows(visitsRoot, 32)
	if err != nil {
		return lastVisitID, lastURLID, nil, err
	}
	urlRows, urlErr := db.ReadRightmostRows(urlsRoot, 32)
	if urlErr != nil && len(visitRows) == 0 {
		return lastVisitID, lastURLID, nil, urlErr
	}

	maxVisitID := lastVisitID
	for _, row := range visitRows {
		if row.rowID > maxVisitID {
			maxVisitID = row.rowID
		}
	}
	maxURLID := lastURLID
	for _, row := range urlRows {
		if row.rowID > maxURLID {
			maxURLID = row.rowID
		}
	}

	if lastVisitID == 0 && lastURLID == 0 {
		return maxVisitID, maxURLID, nil, nil
	}

	var urls []string
	seen := make(map[string]bool)
	addURL := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw != "" && !seen[raw] {
			seen[raw] = true
			urls = append(urls, raw)
		}
	}

	for _, row := range visitRows {
		if row.rowID <= lastVisitID {
			continue
		}
		var urlRowID int64
		if isFirefox {
			if len(row.values) > 2 {
				urlRowID = row.values[2].intVal
			}
		} else {
			if len(row.values) > 1 {
				urlRowID = row.values[1].intVal
			}
		}
		if urlRowID <= 0 {
			continue
		}
		uRow, ok := db.LookupRowByID(urlsRoot, urlRowID)
		if !ok || len(uRow.values) < 2 {
			continue
		}
		addURL(uRow.values[1].strVal)
	}

	for _, row := range urlRows {
		if row.rowID <= lastURLID || len(row.values) < 2 {
			continue
		}
		addURL(row.values[1].strVal)
	}

	return maxVisitID, maxURLID, urls, nil
}
