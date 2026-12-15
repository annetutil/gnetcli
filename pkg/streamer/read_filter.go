package streamer

import (
	"bytes"
	"time"
)

// ReadFilter keeps a possible partial frame across reads of one session.
// A filter must not be shared by concurrent reads or different sessions.
type ReadFilter struct {
	scan    func([]byte) (start, end int)
	hold    time.Duration
	pending []byte
	timer   *time.Timer
}

// NewReadFilter creates a session filter and returns nil if scan is nil.
// The scanner sees a read chunk prefixed with any held tail. It returns
// [start, end) for the first complete frame to drop, (start, start) for an
// incomplete tail to hold, or (len(data), len(data)) to pass all bytes through.
// The hold duration bounds how long an incomplete tail is kept unchanged.
func NewReadFilter(scan func([]byte) (start, end int), hold time.Duration) *ReadFilter {
	if scan == nil {
		return nil
	}
	return &ReadFilter{scan: scan, hold: hold, pending: nil, timer: nil}
}

// Pending returns the tail held for a possible incomplete frame.
func (f *ReadFilter) Pending() []byte {
	if f == nil {
		return nil
	}
	return f.pending
}

func (f *ReadFilter) ready() <-chan time.Time {
	if f == nil || f.timer == nil {
		return nil
	}
	return f.timer.C
}

// Flush releases an unclassified tail without removing any of its bytes.
func (f *ReadFilter) Flush() []byte {
	if f == nil {
		return nil
	}
	if f.timer != nil {
		f.timer.Stop()
		f.timer = nil
	}
	pending := f.pending
	f.pending = nil
	return pending
}

// Append adds the confirmed useful data to dst and keeps only a possible
// partial frame for later. A continuation does not extend its hold time.
func (f *ReadFilter) Append(dst, chunk []byte) []byte {
	if f == nil {
		return append(dst, chunk...)
	}
	select {
	case <-f.ready():
		dst = append(dst, f.Flush()...)
	default:
	}
	data := append(f.pending, chunk...)
	f.pending = nil
	for len(data) > 0 {
		start, end := f.scan(data)
		if start < 0 || end < start || end > len(data) {
			start, end = len(data), len(data)
		}
		dst = append(dst, data[:start]...)
		if end > 0 {
			f.Flush()
		}
		if start == end && end < len(data) {
			if f.timer == nil {
				f.timer = time.NewTimer(f.hold)
			}
			f.pending = bytes.Clone(data[end:])
			return dst
		}
		data = data[end:]
	}
	return dst
}
