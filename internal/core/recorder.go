package core

import (
	"bufio"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

type CaptureConfig struct {
	Root                                                   string
	Device, Inode                                          uint64
	Mode                                                   string
	Responses, Objects, Input, Compress                    bool
	MaxPayloadBytes, MaxBodyBytes, FileMiB, QuotaMiB, Days int
}

func (c *CaptureConfig) valid(kind string) bool {
	return c != nil && (c.Mode == "async" || c.Mode == "sync") && c.MaxPayloadBytes >= 256 && c.MaxPayloadBytes <= 1<<20 &&
		c.MaxBodyBytes >= 256 && c.MaxBodyBytes <= 1<<20 && c.FileMiB >= 1 && c.FileMiB <= 1024 && c.QuotaMiB >= c.FileMiB && c.QuotaMiB <= 102400 &&
		c.Days >= 1 && c.Days <= 3650 && (!c.Objects || kind == "s3" || kind == "aliyun-oss") && (!c.Input || kind == "ssh") &&
		slices.Contains([]string{"mysql", "trino", "http", "redis", "s3", "aliyun-oss", "ssh"}, kind)
}

var (
	errCapture    = errors.New("capture unavailable")
	aliasPattern  = regexp.MustCompile("^[A-Za-z0-9_][A-Za-z0-9_-]*(/[A-Za-z0-9_-]+)*$")
	datePattern   = regexp.MustCompile("^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
	recordPattern = regexp.MustCompile("^mkms-[a-f0-9]{32}\\.(jsonl|cast)(\\.gz)?$")
)

type record struct {
	data, header []byte
	stream       string
	end          bool
	ack          chan error
}

type recorder struct {
	config      CaptureConfig
	kind, alias string
	mu          sync.RWMutex
	closed      bool
	pending     atomic.Int64
	drops       atomic.Uint64
	failed      atomic.Bool
	queue       chan record
	done        chan struct{}
	// Reserve one FIFO slot per admitted async stream for its final frame.
	// Both admission and release run under enqueue, never under disk I/O.
	enqueue sync.Mutex
	streams map[string]bool
	// owned only by the writer
	files map[string]*segment
	dir   *os.File
	date  string
	used  int64
}

type segment struct {
	name string
	f    *os.File
	buf  *bufio.Writer
	size int64
}

func newRecorder(p Profile) (*recorder, error) {
	if !p.Capture.valid(p.Kind) || !aliasPattern.MatchString(p.Name) || p.Router {
		return nil, errCapture
	}
	w := &recorder{config: *p.Capture, kind: p.Kind, alias: url.PathEscape(p.Name), queue: make(chan record, 256+128), done: make(chan struct{}), files: make(map[string]*segment), streams: make(map[string]bool)}
	dir, err := w.directory()
	if err != nil {
		return nil, err
	}
	dir.Close()
	go w.run()
	return w, nil
}

func (w *recorder) send(r record) error {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		return errCapture
	}
	size := int64(len(r.data) + len(r.header))
	if w.config.Mode == "sync" {
		if w.failed.Load() {
			return errCapture
		}
		r.ack = make(chan error, 1)
		w.queue <- r
		return <-r.ack
	}
	w.enqueue.Lock()
	defer w.enqueue.Unlock()
	if r.end {
		if w.streams[r.stream] {
			delete(w.streams, r.stream)
			w.queue <- r
		}
		return nil
	}
	newStream := r.stream != "" && !w.streams[r.stream]
	if len(w.queue) >= 256 || newStream && len(w.streams) >= 128 || w.pending.Load()+size > 8<<20 {
		w.drops.Add(1)
		return nil
	}
	if newStream {
		w.streams[r.stream] = true
	}
	w.pending.Add(size)
	w.queue <- r
	return nil
}

func (w *recorder) close() {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.queue)
	}
	w.mu.Unlock()
	<-w.done
}

func (w *recorder) run() {
	defer close(w.done)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case r, ok := <-w.queue:
			if !ok {
				w.finishAll(false)
				return
			}
			err := w.append(r)
			if err != nil {
				w.failed.Store(true)
				w.drops.Add(1)
				w.finishAll(false)
			}
			if r.ack != nil {
				r.ack <- err
			} else {
				w.pending.Add(-int64(len(r.data) + len(r.header)))
			}
		case <-tick.C:
			for _, s := range w.files {
				if !w.intact(s) || s.buf.Flush() != nil {
					w.failed.Store(true)
					w.drops.Add(1)
					w.finishAll(false)
					break
				}
			}
		}
	}
}

func child(parent *os.File, name string, create bool) (*os.File, error) {
	fd := int(parent.Fd())
	if create {
		if err := unix.Mkdirat(fd, name, 0700); err != nil && err != unix.EEXIST {
			return nil, err
		}
	}
	n, err := unix.Openat(fd, name, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if unix.Fstat(n, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0700 {
		unix.Close(n)
		return nil, errCapture
	}
	return os.NewFile(uintptr(n), name), nil
}

// Open every component relative to a verified descriptor. Bind to the
// directory selected by the user even if the path was later replaced.
func (w *recorder) directory() (*os.File, error) {
	c := w.config
	if !filepath.IsAbs(c.Root) || filepath.Clean(c.Root) != c.Root || c.Root == "/" {
		return nil, errCapture
	}
	parts := strings.Split(c.Root[1:], "/")
	if slices.Contains([]string{"system", "applications", "library", "bin", "sbin", "usr", "etc", "dev", "var", "cores", "opt"}, strings.ToLower(parts[0])) {
		return nil, errCapture
	}
	dir, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	for _, name := range parts {
		if strings.HasSuffix(strings.ToLower(name), ".app") {
			dir.Close()
			return nil, errCapture
		}
		fd, e := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		dir.Close()
		if e != nil {
			return nil, e
		}
		dir = os.NewFile(uintptr(fd), name)
	}
	var st unix.Stat_t
	if unix.Fstat(int(dir.Fd()), &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 ||
		uint64(st.Dev) != c.Device || uint64(st.Ino) != c.Inode {
		dir.Close()
		return nil, errCapture
	}
	for _, name := range []string{w.kind, w.alias} {
		next, e := child(dir, name, true)
		dir.Close()
		if e != nil {
			return nil, e
		}
		dir = next
	}
	return dir, nil
}

func create(dir *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// A descriptor stays valid after rename/unlink. Check that the entry still
// names the original private regular file before writes or compression.
func (w *recorder) intact(s *segment) bool {
	var opened, named unix.Stat_t
	return unix.Fstat(int(s.f.Fd()), &opened) == nil && unix.Fstatat(int(w.dir.Fd()), s.name, &named, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		named.Ino == opened.Ino && named.Dev == opened.Dev && named.Nlink == 1 && named.Uid == uint32(os.Geteuid()) && named.Mode&0777 == 0600 && named.Mode&unix.S_IFMT == unix.S_IFREG
}

func (w *recorder) finish(key string, archive bool) error {
	s := w.files[key]
	delete(w.files, key)
	if s == nil {
		return nil
	}
	if !w.intact(s) {
		s.f.Close()
		return errCapture
	}
	original, statErr := s.f.Stat()
	err := s.buf.Flush()
	closeErr := s.f.Close()
	if statErr != nil || err != nil || closeErr != nil {
		return errCapture
	}
	if !archive || !w.config.Compress {
		return nil
	}
	dir := int(w.dir.Fd())
	fd, err := unix.Openat(dir, s.name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	src := os.NewFile(uintptr(fd), s.name)
	defer src.Close()
	info, err := src.Stat()
	if err != nil || !os.SameFile(original, info) || !info.Mode().IsRegular() || info.Size() != s.size {
		return errCapture
	}
	dst, err := create(w.dir, s.name+".gz")
	if err != nil {
		return err
	}
	z := gzip.NewWriter(dst)
	_, copyErr := io.Copy(z, io.LimitReader(src, s.size))
	zipErr := z.Close()
	size, statErr := dst.Stat()
	if dst.Close() != nil || copyErr != nil || zipErr != nil || statErr != nil {
		unix.Unlinkat(dir, s.name+".gz", 0)
		return errCapture
	}
	if err = unix.Unlinkat(dir, s.name, 0); err != nil {
		return err
	}
	w.used += size.Size() - s.size
	return nil
}

func (w *recorder) finishAll(archive bool) error {
	var err error
	for k := range w.files {
		if w.finish(k, archive) != nil {
			err = errCapture
		}
	}
	if w.dir != nil {
		w.dir.Close()
		w.dir = nil
	}
	return err
}

func (w *recorder) sweep(base *os.File, needed int64) error {
	type oldFile struct {
		date, name string
		size       int64
		modified   time.Time
	}
	var files []oldFile
	active := map[string]bool{}
	for _, s := range w.files {
		active[s.name] = true
	}
	days, err := base.Readdirnames(-1)
	if err != nil {
		return err
	}
	w.used = 0
	for _, day := range days {
		if !datePattern.MatchString(day) {
			continue
		}
		d, e := child(base, day, false)
		if e != nil {
			return e
		}
		names, e := d.Readdirnames(-1)
		if e != nil {
			d.Close()
			return e
		}
		for _, name := range names {
			if !recordPattern.MatchString(name) || active[name] {
				continue
			}
			var st unix.Stat_t
			if unix.Fstatat(int(d.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) {
				d.Close()
				return errCapture
			}
			w.used += st.Size
			files = append(files, oldFile{day, name, st.Size, time.Unix(st.Mtim.Sec, st.Mtim.Nsec)})
		}
		d.Close()
	}
	for _, s := range w.files {
		w.used += s.size
	}
	slices.SortFunc(files, func(a, b oldFile) int { return a.modified.Compare(b.modified) })
	oldest := time.Now().AddDate(0, 0, 1-w.config.Days).Format(time.DateOnly)
	for _, f := range files {
		if f.date >= oldest && w.used+needed <= int64(w.config.QuotaMiB)<<20 {
			continue
		}
		d, e := child(base, f.date, false)
		if e != nil {
			return e
		}
		e = unix.Unlinkat(int(d.Fd()), f.name, 0)
		d.Close()
		if e != nil {
			return e
		}
		w.used -= f.size
	}
	if w.used+needed > int64(w.config.QuotaMiB)<<20 {
		return errCapture
	}
	return nil
}

func (w *recorder) append(r record) error {
	if w.config.Mode == "sync" && w.failed.Load() {
		return errCapture
	}
	if r.end {
		return w.finish(r.stream, false)
	}
	base, err := w.directory()
	if err != nil {
		return err
	}
	defer base.Close()
	today := time.Now().Format(time.DateOnly)
	first := w.dir == nil || w.date != today
	if first {
		if err = w.finishAll(true); err != nil {
			return err
		}
		w.dir, err = child(base, today, true)
		if err != nil {
			return err
		}
		w.date = today
	} else {
		var a, b unix.Stat_t
		if unix.Fstatat(int(base.Fd()), today, &a, unix.AT_SYMLINK_NOFOLLOW) != nil || unix.Fstat(int(w.dir.Fd()), &b) != nil || a.Dev != b.Dev || a.Ino != b.Ino || a.Mode&0777 != 0700 {
			return errCapture
		}
	}
	s := w.files[r.stream]
	if s != nil && !w.intact(s) {
		return errCapture
	}
	n := int64(len(r.data))
	limit := int64(w.config.FileMiB) << 20
	if s != nil && s.size+n > limit {
		if err = w.finish(r.stream, true); err != nil {
			return err
		}
		s = nil
	}
	if s == nil {
		n += int64(len(r.header))
	}
	if n > limit {
		return errCapture
	}
	if first || w.used+n > int64(w.config.QuotaMiB)<<20 {
		if err = w.sweep(base, n); err != nil {
			return err
		}
	}
	if s == nil {
		if len(w.files) >= 129 {
			return errCapture
		}
		var id [16]byte
		rand.Read(id[:])
		name := "mkms-" + hex.EncodeToString(id[:]) + ".jsonl"
		if r.stream != "" {
			name = "mkms-" + hex.EncodeToString(id[:]) + ".cast"
		}
		file, e := create(w.dir, name)
		if e != nil {
			return e
		}
		s = &segment{name: name, f: file, buf: bufio.NewWriterSize(file, 64<<10)}
		w.files[r.stream] = s
		if _, err = s.buf.Write(r.header); err != nil {
			return err
		}
	}
	if _, err = s.buf.Write(r.data); err != nil {
		return err
	}
	w.used += n
	s.size += n
	if r.ack != nil {
		return s.buf.Flush()
	}
	return nil
}
