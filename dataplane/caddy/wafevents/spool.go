package wafevents

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// WriterName is the value for SecAuditLogType.
const WriterName = "teledata_events"

func init() {
	plugins.RegisterAuditLogWriter(WriterName, func() plugintypes.AuditLogWriter { return &writer{} })
}

// Spool limits. Files are completed (renamed from .part to .ndjson) by age or size; the ingestor
// only reads completed files. When the spool holds MaxSpoolBytes, new events are dropped and counted.
var (
	BufferSize    = 10000
	RotateAge     = 2 * time.Second
	RotateBytes   = int64(16 << 20)
	MaxSpoolBytes = int64(512 << 20)
)

// Spooler owns one spool directory. It is shared by every WAF instance (site) writing to that directory.
type Spooler struct {
	dir     string
	ch      chan []byte
	dropped atomic.Int64
	written atomic.Int64
	logger  *slog.Logger

	f       *os.File
	name    string
	size    int64
	opened  time.Time
	quit    chan struct{} // closed by StopSpoolersUnder; the queue itself is never closed
	stopped chan struct{}
}

var (
	spoolersMu sync.Mutex
	spoolers   = map[string]*Spooler{}
)

// SpoolerFor returns the process-wide spooler of dir, starting it on first use.
func SpoolerFor(dir string) (*Spooler, error) {
	spoolersMu.Lock()
	defer spoolersMu.Unlock()
	if s, ok := spoolers[dir]; ok {
		return s, nil
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("spool dir: %w", err)
	}
	s := &Spooler{dir: dir, ch: make(chan []byte, BufferSize), quit: make(chan struct{}), stopped: make(chan struct{}),
		logger: slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("component", "waf_events")}
	go s.run()
	spoolers[dir] = s
	return s, nil
}

// StopSpoolersUnder completes the current file of every spooler whose directory is root or below it,
// stops them and forgets them. Tests call it before their temporary directory is removed; a running
// proxy never does (its spoolers live as long as the process). Events queued before the stop are
// written; later ones are dropped once the queue is full.
func StopSpoolersUnder(root string) {
	spoolersMu.Lock()
	var stop []*Spooler
	for dir, s := range spoolers {
		if dir == root || strings.HasPrefix(dir, root+string(filepath.Separator)) {
			stop = append(stop, s)
			delete(spoolers, dir)
		}
	}
	spoolersMu.Unlock()
	for _, s := range stop {
		close(s.quit) // later Enqueue calls are dropped once the queue is full, never a panic
		<-s.stopped
	}
}

// Enqueue never blocks: when the buffer is full the event is dropped and counted (ADR-0005).
func (s *Spooler) Enqueue(line []byte) {
	select {
	case s.ch <- line:
	default:
		s.dropped.Add(1)
	}
}

// Stats returns events written and dropped since start.
func (s *Spooler) Stats() (written, dropped int64) { return s.written.Load(), s.dropped.Load() }

func (s *Spooler) run() {
	tick := time.NewTicker(RotateAge / 2)
	report := time.NewTicker(time.Minute)
	defer tick.Stop()
	defer report.Stop()
	var lastDropped int64
	for {
		select {
		case <-s.quit:
			for drained := false; !drained; { // what is already queued is still written
				select {
				case line := <-s.ch:
					s.write(line)
				default:
					drained = true
				}
			}
			s.complete()
			close(s.stopped)
			return
		case line := <-s.ch:
			s.write(line)
		case <-tick.C:
			if s.f != nil && time.Since(s.opened) >= RotateAge {
				s.complete()
			}
		case <-report.C:
			if d := s.dropped.Load(); d != lastDropped {
				s.logger.Warn("security events dropped", "dropped_total", d, "written_total", s.written.Load())
				lastDropped = d
			}
		}
	}
}

func (s *Spooler) spoolBytes() int64 {
	var total int64
	entries, _ := os.ReadDir(s.dir)
	for _, e := range entries {
		if fi, err := e.Info(); err == nil && !e.IsDir() {
			total += fi.Size()
		}
	}
	return total
}

func (s *Spooler) write(line []byte) {
	if s.f == nil {
		if s.spoolBytes() >= MaxSpoolBytes {
			s.dropped.Add(1)
			return
		}
		s.name = filepath.Join(s.dir, fmt.Sprintf("events-%d-%d.ndjson.part", time.Now().UnixNano(), os.Getpid()))
		f, err := os.OpenFile(s.name, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o640)
		if err != nil {
			s.logger.Error("open spool file", "err", err)
			s.dropped.Add(1)
			return
		}
		s.f, s.size, s.opened = f, 0, time.Now()
	}
	n, err := s.f.Write(line)
	if err != nil {
		s.logger.Error("write spool file", "err", err)
		s.dropped.Add(1)
		return
	}
	s.size += int64(n)
	s.written.Add(1)
	if s.size >= RotateBytes {
		s.complete()
	}
}

// complete closes the current file and publishes it for the ingestor.
func (s *Spooler) complete() {
	if s.f == nil {
		return
	}
	if err := s.f.Close(); err != nil {
		s.logger.Error("close spool file", "err", err)
	}
	if err := os.Rename(s.name, strings.TrimSuffix(s.name, ".part")); err != nil {
		s.logger.Error("publish spool file", "err", err)
	}
	s.f = nil
}

// writer is the Coraza audit-log writer of one WAF instance (one site).
type writer struct {
	site string
	sp   *Spooler
}

func (w *writer) Init(c plugintypes.AuditLogConfig) error {
	// SecAuditLog /spool/<site>: the directory is the spool, the last element names the site.
	target := filepath.Clean(c.Target)
	w.site = filepath.Base(target)
	if w.site == "" || w.site == "." || w.site == "/" {
		return fmt.Errorf("waf_events: SecAuditLog must be <spool-dir>/<site>, got %q", c.Target)
	}
	sp, err := SpoolerFor(filepath.Dir(target))
	if err != nil {
		return err
	}
	w.sp = sp
	return nil
}

// Write runs on the request path (logging phase): it must never panic or block. Any unexpected
// panic while building the event is converted into a dropped, counted event.
func (w *writer) Write(al plugintypes.AuditLog) (err error) {
	defer func() {
		if r := recover(); r != nil {
			w.sp.dropped.Add(1)
			err = fmt.Errorf("waf_events: event dropped after panic: %v", r)
		}
	}()
	b, err := json.Marshal(FromAuditLog(w.site, al, time.Now()))
	if err != nil {
		return fmt.Errorf("waf_events: marshal: %w", err)
	}
	w.sp.Enqueue(append(b, '\n'))
	return nil
}

func (w *writer) Close() error { return nil }

// EnqueueEvent marshals and enqueues an event without blocking.
func (s *Spooler) EnqueueEvent(ev Event) error {
	b, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("waf_events: marshal: %w", err)
	}
	s.Enqueue(append(b, '\n'))
	return nil
}
