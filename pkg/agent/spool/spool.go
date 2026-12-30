package spool

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"google.golang.org/protobuf/proto"

	pb "sentinel/pkg/common"
)

const (
	defaultMaxBytes = 16 << 20 // 16 MiB
	keyFileName     = "spool.key"
	walFileName     = "events.wal"
	nonceSize       = 12
)

// DiskSpool is a bounded, AES-256-GCM encrypted persistent write-ahead queue
// for endpoint protobuf events during server outages or agent restarts.
type DiskSpool struct {
	mu       sync.Mutex
	dir      string
	walPath  string
	maxBytes int64
	aead     cipher.AEAD
	file     *os.File
	size     int64
	count    int
}

// Open opens or creates an encrypted DiskSpool under dir.
func Open(dir string, maxBytes int64) (*DiskSpool, error) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxBytes
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("spool mkdir: %w", err)
	}
	key, err := loadOrCreateKey(filepath.Join(dir, keyFileName))
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("spool cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("spool gcm: %w", err)
	}

	walPath := filepath.Join(dir, walFileName)
	f, err := os.OpenFile(walPath, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("spool open wal: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}

	s := &DiskSpool{
		dir:      dir,
		walPath:  walPath,
		maxBytes: maxBytes,
		aead:     aead,
		file:     f,
		size:     st.Size(),
	}
	s.count = s.countRecordsLocked()
	return s, nil
}

func loadOrCreateKey(path string) ([]byte, error) {
	if raw, err := os.ReadFile(path); err == nil && len(raw) == 32 {
		return raw, nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("spool keygen: %w", err)
	}
	if err := os.WriteFile(path, key, 0o600); err != nil {
		return nil, fmt.Errorf("spool write key: %w", err)
	}
	return key, nil
}

func (s *DiskSpool) countRecordsLocked() int {
	if s.size == 0 {
		return 0
	}
	f, err := os.Open(s.walPath)
	if err != nil {
		return 0
	}
	defer f.Close()
	n := 0
	var lenBuf [4]byte
	for {
		if _, err := io.ReadFull(f, lenBuf[:]); err != nil {
			break
		}
		recLen := int64(binary.BigEndian.Uint32(lenBuf[:]))
		if recLen <= int64(nonceSize+s.aead.Overhead()) || recLen > s.maxBytes {
			break
		}
		if _, err := f.Seek(recLen, io.SeekCurrent); err != nil {
			break
		}
		n++
	}
	return n
}

// Enqueue encrypts and appends one event to the WAL. When maxBytes would be
// exceeded, the record is rejected cleanly with ErrSpoolFull.
var ErrSpoolFull = errors.New("disk spool is full")

func (s *DiskSpool) Enqueue(ev *pb.Event) error {
	if ev == nil {
		return nil
	}
	plain, err := proto.Marshal(ev)
	if err != nil {
		return fmt.Errorf("spool marshal: %w", err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("spool nonce: %w", err)
	}
	sealed := s.aead.Seal(nonce, nonce, plain, nil)

	frame := make([]byte, 4+len(sealed))
	binary.BigEndian.PutUint32(frame[0:4], uint32(len(sealed)))
	copy(frame[4:], sealed)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return errors.New("spool closed")
	}
	if s.size+int64(len(frame)) > s.maxBytes {
		return ErrSpoolFull
	}
	if _, err := s.file.Write(frame); err != nil {
		return fmt.Errorf("spool write: %w", err)
	}
	s.size += int64(len(frame))
	s.count++
	return nil
}

// DrainBatch reads and decrypts up to max events from the front of the WAL,
// rewriting any remaining unread records back to the file.
func (s *DiskSpool) DrainBatch(max int) ([]*pb.Event, error) {
	if max <= 0 {
		max = 100
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil || s.size == 0 {
		return nil, nil
	}

	_ = s.file.Close()
	data, err := os.ReadFile(s.walPath)
	if err != nil {
		s.reopenLocked()
		return nil, err
	}

	var events []*pb.Event
	pos := 0
	for len(events) < max && pos+4 <= len(data) {
		recLen := int(binary.BigEndian.Uint32(data[pos : pos+4]))
		pos += 4
		if recLen <= nonceSize+s.aead.Overhead() || pos+recLen > len(data) {
			pos = len(data)
			break
		}
		sealed := data[pos : pos+recLen]
		pos += recLen
		plain, openErr := s.aead.Open(nil, sealed[:nonceSize], sealed[nonceSize:], nil)
		if openErr != nil {
			continue
		}
		var ev pb.Event
		if proto.Unmarshal(plain, &ev) == nil {
			events = append(events, &ev)
		}
	}

	rem := data[pos:]
	tmp := s.walPath + ".tmp"
	if err := os.WriteFile(tmp, rem, 0o600); err == nil {
		_ = os.Rename(tmp, s.walPath)
	}
	s.size = int64(len(rem))
	s.count = s.countRecordsLocked()
	s.reopenLocked()
	return events, nil
}

func (s *DiskSpool) reopenLocked() {
	if f, err := os.OpenFile(s.walPath, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600); err == nil {
		s.file = f
	} else {
		s.file = nil
	}
}

// Count returns the number of queued events currently persisted on disk.
func (s *DiskSpool) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count
}

// Close closes the underlying WAL file handle.
func (s *DiskSpool) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	return err
}
