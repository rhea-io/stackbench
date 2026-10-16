package main

import (
	"bytes"
	"io"
	"syscall"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/waiter"
)

type scatterWriter struct {
	vectors       [][]byte
	index, offset int
}

func (w *scatterWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) != 0 && w.index < len(w.vectors) {
		n := copy(w.vectors[w.index][w.offset:], p)
		total += n
		p = p[n:]
		w.offset += n
		if w.offset == len(w.vectors[w.index]) {
			w.index++
			w.offset = 0
		}
	}
	if len(p) != 0 {
		return total, io.ErrShortWrite
	}
	return total, nil
}
func totalLength(v [][]byte) int {
	n := 0
	for _, b := range v {
		n += len(b)
	}
	return n
}
func receive(fd int, v [][]byte, flags int) int64 {
	if flags & ^(syscall.MSG_DONTWAIT|syscall.MSG_PEEK|syscall.MSG_NOSIGNAL) != 0 {
		return -int64(syscall.EOPNOTSUPP)
	}
	s, e := getSocket(fd)
	if e != 0 {
		return int64(e)
	}
	if totalLength(v) == 0 {
		return 0
	}
	return s.retry(waiter.ReadableEvents, flags&syscall.MSG_DONTWAIT != 0, func() int64 {
		w := scatterWriter{vectors: v}
		result, err := s.ep.Read(&w, tcpip.ReadOptions{Peek: flags&syscall.MSG_PEEK != 0})
		if result.Count > 0 {
			if flags&syscall.MSG_PEEK == 0 {
				s.ep.ModerateRecvBuf(result.Count)
			}
			return int64(result.Count)
		}
		return int64(errno(err))
	})
}
func send(fd int, v [][]byte, flags int) int64 {
	if flags & ^(syscall.MSG_DONTWAIT|syscall.MSG_NOSIGNAL) != 0 {
		return -int64(syscall.EOPNOTSUPP)
	}
	s, e := getSocket(fd)
	if e != 0 {
		return int64(e)
	}
	length := totalLength(v)
	if length == 0 {
		return 0
	}
	// Write may retain payload bytes: never lend it a C buffer, even temporarily.
	owned := make([]byte, 0, length)
	for _, b := range v {
		owned = append(owned, b...)
	}
	return s.retry(waiter.WritableEvents, flags&syscall.MSG_DONTWAIT != 0, func() int64 {
		n, err := s.ep.Write(bytes.NewReader(owned), tcpip.WriteOptions{})
		if n > 0 {
			return n
		}
		return int64(errno(err))
	})
}
