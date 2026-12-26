package file

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/lixenwraith/logwisp/internal/config"
	"github.com/lixenwraith/logwisp/internal/core"
)

// place is how far a file was read or delivered, with the lines before there:
// by its inode and those it is known again under another name, and not taken
// for the file that has its name, or its inode, by then
type place struct {
	Name   string    `json:"name"` // the name it was followed under
	Inode  uint64    `json:"inode"`
	Offset int64     `json:"offset"`
	Tail   []byte    `json:"tail"`
	Time   time.Time `json:"time"` // the file's then: what came after it is later, should it be gone
}

// in reports whether file, of size bytes, is the one the place is in
func (p place) in(file *os.File, size int64) bool {
	return len(p.Tail) > 0 && leads(file, p.Offset, size, p.Tail)
}

func (p place) equal(q place) bool {
	return p.Name == q.Name && p.Inode == q.Inode && p.Offset == q.Offset && bytes.Equal(p.Tail, q.Tail)
}

// kept is a place as it is on disk, in no slot, 0, before it first is
type kept struct {
	place
	slot int
}

// readers knows the source's files by what they are, whatever their names: one
// watcher reads a file at a time, and the next goes on from where that one got
type readers struct {
	mu    sync.Mutex
	files map[uint64]*reading // by inode
	left  []uint64            // those let go, oldest first
	over  []*reading          // those whose own place on disk is to go
}

// reading is a file some watcher has open, or how far the last one read it, and
// what of that is still on its way. One let go that has a followed name by now is
// loose until the watcher of that name has its place in it: where no name's place
// is in it meanwhile, it has one of its own on disk.
type reading struct {
	by    *fileWatcher
	at    place
	owed  *leg
	loose bool
	disk  kept
}

// look says of a file whether another watcher reads it, or else how far one did
func (r *readers) look(w *fileWatcher, file *os.File, info os.FileInfo) (at place, busy, known bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f := r.files[inodeOf(info)]
	switch {
	case f == nil:
		return at, false, false
	case f.by != nil:
		return at, f.by != w, false
	}
	return f.at, false, f.at.in(file, info.Size()) // else a freed inode, used again
}

// take has w read the file from now on; false when another watcher does. The
// file is open in w until it lets it go, so its inode is no other's meanwhile.
// owed is what the one before read of it and is not delivered yet.
func (r *readers) take(w *fileWatcher, info os.FileInfo) (owed *leg, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	inode := inodeOf(info)
	f := r.files[inode]
	switch {
	case inode == 0: // the platform gives none: each name is a file
	case f == nil:
		r.set(inode, &reading{by: w})
	case f.by != nil:
		return nil, f.by == w
	default:
		f.by, owed = w, f.owed
	}
	return owed, true
}

func (r *readers) set(inode uint64, f *reading) {
	if r.files == nil {
		r.files = map[uint64]*reading{}
	}
	r.files[inode] = f
}

// leave has w let go of the file at was read in; followed is whether it has a
// name of the pattern by now. The places of the last maxFollowed files let go are
// known, for the names a rotation gives them.
func (r *readers) leave(w *fileWatcher, at place, followed bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f := r.files[at.Inode]
	if f == nil || f.by != w {
		return
	}
	f.by, f.at, f.owed = nil, at, w.trail.last()
	f.loose = f.loose || followed && w.trail != nil
	r.left = append(r.left, at.Inode)
	if len(r.left) > maxFollowed {
		if f := r.files[r.left[0]]; f != nil && f.by == nil {
			delete(r.files, r.left[0])
			if f.loose = false; w.trail != nil {
				r.over = append(r.over, f)
			}
		}
		r.left = slices.Delete(r.left, 0, 1)
	}
}

// restore has the file of a place found on disk known, at the furthest of those
// in it: each says all before it was delivered. One without a name is a loose
// file's, and is to go when followed, its file having such a name, is false.
func (r *readers) restore(k kept, followed bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if k.Name == "" && !followed {
		r.over = append(r.over, &reading{disk: k})
		return
	}
	f := r.files[k.Inode]
	if f == nil {
		f = &reading{at: k.place}
		r.set(k.Inode, f)
	} else if k.Offset > f.at.Offset {
		f.at = k.place
	}
	if k.Name == "" {
		f.loose, f.disk = true, k
	}
}

// adrift gives the loose files' places to be on disk, where the trails' are to
// be now
func (r *readers) adrift(now map[*trail]place) map[*reading]place {
	r.mu.Lock()
	defer r.mu.Unlock()
	var in map[uint64]bool // the files that a name's place is in, made when one is loose
	at := map[*reading]place{}
	for inode, f := range r.files {
		if !f.loose {
			continue
		}
		if f.by != nil && now[f.by.trail].Inode == inode {
			f.loose, r.over = false, append(r.over, f)
			continue
		}
		if in == nil {
			in = make(map[uint64]bool, len(now))
			for _, p := range now {
				in[p.Inode] = true
			}
		}
		if !in[inode] && f.owed.arrived() {
			at[f] = place{Inode: inode, Offset: f.at.Offset, Tail: f.at.Tail, Time: f.at.Time}
		}
	}
	return at
}

// settled takes the files whose own place on disk is to go
func (r *readers) settled() []*reading {
	r.mu.Lock()
	defer r.mu.Unlock()
	over := slices.DeleteFunc(r.over, func(f *reading) bool { return f.loose })
	r.over = nil
	return over
}

// trail follows the lines read under a name to their delivery. Its place moves
// on once everything before it is delivered.
type trail struct {
	mu   sync.Mutex
	legs []*leg // read and not all delivered, oldest first
	at   place
	run  *core.Run
	disk kept
}

// leg is a batch of lines on its way, or none where only the place moves
type leg struct {
	of   *trail
	to   place // the place once it is delivered
	done bool
	past bool     // the place is there
	then []func() // to run once it is
}

// step has the trail go on to a place no line of its own leads to: past lines
// that make no entry, or in a file another watcher read so far, whose lines the
// place is not to be ahead of: it waits for them, the leg owed.
func (t *trail) step(to place, owed *leg) {
	l := &leg{of: t, to: to}
	t.mu.Lock()
	t.legs = append(t.legs, l)
	t.mu.Unlock()
	arrive := func() { t.settle(l, true) }
	if owed != nil {
		owed.of.mu.Lock()
		if !owed.past {
			owed.then = append(owed.then, arrive)
			owed.of.mu.Unlock()
			return
		}
		owed.of.mu.Unlock()
	}
	arrive()
}

// ask gives the n entries that lead to a place the receipt that moves it there
func (t *trail) ask(to place, n int) *core.Receipt {
	l := &leg{of: t, to: to}
	t.mu.Lock()
	t.legs = append(t.legs, l)
	t.mu.Unlock()
	return core.NewReceipt(t.run, n, func(delivered bool) { t.settle(l, delivered) })
}

// settle moves the place past the legs delivered. One that is lost holds it
// before: the next start sends from there.
func (t *trail) settle(l *leg, delivered bool) {
	t.mu.Lock()
	l.done = delivered
	var then []func()
	for len(t.legs) > 0 && t.legs[0].done {
		first := t.legs[0]
		t.at, t.legs = first.to, t.legs[1:]
		first.past, then = true, append(then, first.then...)
	}
	t.mu.Unlock()
	for _, arrive := range then { // of other trails, so outside this one's lock
		arrive()
	}
}

// last is the leg everything read so far is delivered with, nil when it is, or
// where nothing follows it
func (t *trail) last() *leg {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if n := len(t.legs); n > 0 {
		return t.legs[n-1]
	}
	return nil
}

// arrived reports whether the leg is delivered, and all before it
func (l *leg) arrived() bool {
	if l == nil {
		return true
	}
	l.of.mu.Lock()
	defer l.of.mu.Unlock()
	return l.past
}

// now is the trail's place, and whether all it follows is delivered
func (t *trail) now() (at place, all bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.at, len(t.legs) == 0
}

// places is the file the source keeps its places in: a line of slotBytes each,
// written in place, so that saving one costs one small write and a process
// killed during it leaves the others, and that one as it was or as it is. The
// first line says that the source has started before, and on what.
type places struct {
	file *os.File
	free []int    // slots before next that hold no place
	next int      // the first slot past them
	mark *started // the first line to be written, nil once it is there
}

// slotBytes holds a place whole: a name of 255 bytes escaped, and its last lines
const slotBytes = 4 << 10

// started is the first line of the file
type started struct {
	Directory string `json:"directory"`
	Pattern   string `json:"pattern"`
}

// openPlaces opens the file at path, making it if need be, for this process
// alone, and reads the places in it, one without a name being a loose file's;
// begun is whether the source has run on this directory and pattern before
func openPlaces(path string, on started) (p *places, found []kept, begun bool, err error) {
	dir, name := filepath.Split(path)
	if err := config.LogDir(filepath.Clean(dir), name); err != nil {
		return nil, nil, false, err
	}
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, nil, false, err
	}
	defer func() {
		if err != nil {
			file.Close()
		}
	}()
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, nil, false, fmt.Errorf("%s: another lw, or another source, keeps its places there: %w", path, err)
	}
	data, err := io.ReadAll(io.LimitReader(file, (1+2*maxFollowed)*slotBytes))
	if err != nil {
		return nil, nil, false, err
	}
	p = &places{file: file, next: 1}
	for i := 0; i*slotBytes < len(data); i++ {
		line := bytes.Trim(data[i*slotBytes:min((i+1)*slotBytes, len(data))], " \n\x00") // NULs are what a power cut may leave
		if i == 0 {
			var was started
			if len(line) > 0 && json.Unmarshal(line, &was) != nil {
				return nil, nil, false, fmt.Errorf("%s holds no places of a file source: name another file", path)
			}
			begun = was == on
			continue
		}
		p.next = i + 1
		var at place
		if len(line) == 0 || json.Unmarshal(line, &at) != nil || at.Name != "" && at.Name != filepath.Base(at.Name) || at.Offset < 0 {
			p.free = append(p.free, i)
			continue
		}
		found = append(found, kept{at, i})
	}
	return p, found, begun, nil
}

// write puts v in a slot, blanks when it is nil
func (p *places) write(slot int, v any) error {
	line := bytes.Repeat([]byte{' '}, slotBytes)
	line[slotBytes-1] = '\n'
	if v != nil {
		text, err := json.Marshal(v)
		if err == nil && len(text) >= slotBytes {
			err = errors.New("a place over its slot")
		}
		if err != nil {
			return err
		}
		copy(line, text)
	}
	_, err := p.file.WriteAt(line, int64(slot)*slotBytes)
	return err
}

// begin writes the first line where it is due
func (p *places) begin() error {
	if p.mark == nil {
		return nil
	}
	err := p.write(0, p.mark)
	if err == nil {
		p.mark = nil
	}
	return err
}

// keep has the place at on disk, where that differs from what is there
func (p *places) keep(k *kept, at place) error {
	if k.equal(at) {
		return nil
	}
	if k.slot == 0 {
		if n := len(p.free); n > 0 {
			k.slot, p.free = p.free[n-1], p.free[:n-1]
		} else {
			k.slot, p.next = p.next, p.next+1
		}
	}
	err := p.write(k.slot, at)
	if err == nil {
		k.place = at
	}
	return err
}

// drop takes a place from the disk
func (p *places) drop(k *kept) error {
	if k.slot == 0 {
		return nil
	}
	err := p.write(k.slot, nil)
	if err == nil {
		p.free, *k = append(p.free, k.slot), kept{}
	}
	return err
}
