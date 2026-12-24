package internal

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/chzyer/readline"
)

type trackingReadCloser struct {
	data   []byte
	readAt int
	err    error
	closed bool
}

func (r *trackingReadCloser) Read(p []byte) (int, error) {
	if r.readAt >= len(r.data) {
		if r.err != nil {
			return 0, r.err
		}
		return 0, io.EOF
	}
	n := copy(p, r.data[r.readAt:])
	r.readAt += n
	if r.readAt >= len(r.data) && r.err != nil {
		return n, r.err
	}
	return n, nil
}

func (r *trackingReadCloser) Close() error {
	r.closed = true
	return nil
}

func TestTabInterceptReadCloser(t *testing.T) {
	t.Run("intercepts Tab and replaces with CharInterrupt", func(t *testing.T) {
		src := &trackingReadCloser{data: []byte{readline.CharTab}}
		w := newTabInterceptReadCloser(src)

		buf := make([]byte, 8)
		n, err := w.Read(buf)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if n != 1 || buf[0] != readline.CharInterrupt {
			t.Fatalf("got %v (n=%d), want [%d]", buf[:n], n, readline.CharInterrupt)
		}
		if !w.TabPressed() {
			t.Fatal("expected TabPressed() == true")
		}
	})

	t.Run("truncates bytes after Tab", func(t *testing.T) {
		src := &trackingReadCloser{data: []byte{'a', 'b', readline.CharTab, 'c', 'd'}}
		w := newTabInterceptReadCloser(src)

		buf := make([]byte, 8)
		n, err := w.Read(buf)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []byte{'a', 'b', readline.CharInterrupt}
		if !bytes.Equal(buf[:n], want) {
			t.Fatalf("got %v, want %v", buf[:n], want)
		}
		if !w.TabPressed() {
			t.Fatal("expected TabPressed() == true")
		}
	})

	t.Run("passes normal bytes unchanged", func(t *testing.T) {
		src := &trackingReadCloser{data: []byte("prod\n")}
		w := newTabInterceptReadCloser(src)

		buf := make([]byte, 8)
		n, err := w.Read(buf)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(buf[:n]) != "prod\n" {
			t.Fatalf("got %q, want %q", string(buf[:n]), "prod\n")
		}
		if w.TabPressed() {
			t.Fatal("expected TabPressed() == false")
		}
	})

	t.Run("Close is a no-op", func(t *testing.T) {
		src := &trackingReadCloser{data: []byte("x")}
		w := newTabInterceptReadCloser(src)

		if err := w.Close(); err != nil {
			t.Fatalf("unexpected close error: %v", err)
		}
		if src.closed {
			t.Fatal("underlying reader must not be closed")
		}
	})

	t.Run("propagates non-EOF error when no Tab read", func(t *testing.T) {
		sentinel := errors.New("boom")
		src := &trackingReadCloser{err: sentinel}
		w := newTabInterceptReadCloser(src)

		buf := make([]byte, 4)
		_, err := w.Read(buf)
		if !errors.Is(err, sentinel) {
			t.Fatalf("got err %v, want %v", err, sentinel)
		}
		if w.TabPressed() {
			t.Fatal("expected TabPressed() == false")
		}
	})
}

type trackingWriteCloser struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	closed bool
}

func (w *trackingWriteCloser) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *trackingWriteCloser) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	return nil
}

func (w *trackingWriteCloser) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func TestUpdateCursorY(t *testing.T) {
	tests := []struct {
		name  string
		start int
		input string
		want  int
	}{
		{
			name:  "newlines advance cursor",
			start: 0,
			input: "line1\nline2\nline3\n",
			want:  3,
		},
		{
			name:  "moveUp and moveDown adjust cursor",
			start: 2,
			input: "\033[1Afoo\033[1Bbar\033[1B",
			want:  3,
		},
		{
			name:  "moveUp clamps at zero",
			start: 1,
			input: "\033[1A\033[1A\033[1A",
			want:  0,
		},
		{
			name:  "multi-digit moveUp and moveDown",
			start: 1,
			input: "\033[12B\033[5A\033[20A",
			want:  0,
		},
		{
			name:  "unrelated ANSI sequences ignored",
			start: 2,
			input: "\033[2K\r\033[?25l\033[32mhello\033[0m",
			want:  2,
		},
		{
			name:  "screenbuf redraw sequence",
			start: 0,
			input: "\033[2K\rSelect\n\033[2K\rItem 1\n\033[2K\rItem 2\n\033[1A\033[1A",
			want:  1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := updateCursorY(tt.start, []byte(tt.input)); got != tt.want {
				t.Errorf("updateCursorY(%d, %q) = %d, want %d", tt.start, tt.input, got, tt.want)
			}
		})
	}
}

func TestTabAwareStdout(t *testing.T) {
	t.Run("forwards writes and tracks curY before Tab", func(t *testing.T) {
		var tabPressed atomic.Bool
		dst := &trackingWriteCloser{}
		out := newTabAwareStdout(dst, &tabPressed)

		data := "header\nitem1\nitem2\n\033[1A"
		n, err := out.Write([]byte(data))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if n != len(data) {
			t.Fatalf("got n=%d, want %d", n, len(data))
		}
		if dst.String() != data {
			t.Fatalf("got %q, want %q", dst.String(), data)
		}

		out.CleanupOnTab()
		wantCleanup := "\r\033[2A\033[J\033[?25h"
		if got := dst.String()[len(data):]; got != wantCleanup {
			t.Fatalf("cleanup = %q, want %q", got, wantCleanup)
		}

		// curY should be reset to 0 after CleanupOnTab.
		out.CleanupOnTab()
		wantSecond := "\r\033[J\033[?25h"
		if got := dst.String()[len(data)+len(wantCleanup):]; got != wantSecond {
			t.Fatalf("second cleanup = %q, want %q", got, wantSecond)
		}
	})

	t.Run("drops all writes once Tab is pressed", func(t *testing.T) {
		var tabPressed atomic.Bool
		dst := &trackingWriteCloser{}
		out := newTabAwareStdout(dst, &tabPressed)

		initial := "line1\nline2\n"
		if _, err := out.Write([]byte(initial)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		tabPressed.Store(true)

		stale := "\033[1Astale redraw\n\n\n"
		n, err := out.Write([]byte(stale))
		if err != nil {
			t.Fatalf("unexpected error on dropped write: %v", err)
		}
		if n != len(stale) {
			t.Fatalf("got n=%d on dropped write, want %d", n, len(stale))
		}
		if dst.String() != initial {
			t.Fatalf("stale write leaked to underlying writer: got %q, want %q", dst.String(), initial)
		}

		out.CleanupOnTab()
		wantCleanup := "\r\033[2A\033[J\033[?25h"
		if got := dst.String()[len(initial):]; got != wantCleanup {
			t.Fatalf("cleanup = %q, want %q", got, wantCleanup)
		}
	})

	t.Run("Close is a no-op", func(t *testing.T) {
		var tabPressed atomic.Bool
		dst := &trackingWriteCloser{}
		out := newTabAwareStdout(dst, &tabPressed)

		if err := out.Close(); err != nil {
			t.Fatalf("unexpected close error: %v", err)
		}
		if dst.closed {
			t.Fatal("underlying writer must not be closed")
		}
	})

	t.Run("concurrent Write, Tab press, and CleanupOnTab are race-free", func(t *testing.T) {
		var tabPressed atomic.Bool
		dst := &trackingWriteCloser{}
		out := newTabAwareStdout(dst, &tabPressed)

		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 200; j++ {
					_, _ = out.Write([]byte("row\n\033[1A\033[1B"))
				}
			}()
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			tabPressed.Store(true)
			out.CleanupOnTab()
		}()

		wg.Wait()
	})
}

func TestFormatPortalTabLine(t *testing.T) {
	tests := []struct {
		name   string
		names  []string
		active string
		want   string
	}{
		{
			name:   "two portals first active",
			names:  []string{"nine", "streamco"},
			active: "nine",
			want:   "Portal: [nine]  streamco",
		},
		{
			name:   "two portals second active",
			names:  []string{"nine", "streamco"},
			active: "streamco",
			want:   "Portal: nine  [streamco]",
		},
		{
			name:   "three portals first active",
			names:  []string{"alpha", "beta", "gamma"},
			active: "alpha",
			want:   "Portal: [alpha]  beta  gamma",
		},
		{
			name:   "three portals middle active",
			names:  []string{"alpha", "beta", "gamma"},
			active: "beta",
			want:   "Portal: alpha  [beta]  gamma",
		},
		{
			name:   "three portals last active",
			names:  []string{"alpha", "beta", "gamma"},
			active: "gamma",
			want:   "Portal: alpha  beta  [gamma]",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := FormatPortalTabLine(tt.names, tt.active); got != tt.want {
				t.Errorf("FormatPortalTabLine(%v, %q) = %q, want %q", tt.names, tt.active, got, tt.want)
			}
		})
	}
}

func TestNextPortalName(t *testing.T) {
	tests := []struct {
		name    string
		names   []string
		current string
		want    string
	}{
		{
			name:    "empty slice returns empty string",
			names:   nil,
			current: "nine",
			want:    "",
		},
		{
			name:    "advances to next portal",
			names:   []string{"nine", "streamco"},
			current: "nine",
			want:    "streamco",
		},
		{
			name:    "wraps around to first portal",
			names:   []string{"nine", "streamco"},
			current: "streamco",
			want:    "nine",
		},
		{
			name:    "three portals middle to last",
			names:   []string{"alpha", "beta", "gamma"},
			current: "beta",
			want:    "gamma",
		},
		{
			name:    "missing current falls back to first",
			names:   []string{"nine", "streamco"},
			current: "unknown",
			want:    "nine",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := NextPortalName(tt.names, tt.current); got != tt.want {
				t.Errorf("NextPortalName(%v, %q) = %q, want %q", tt.names, tt.current, got, tt.want)
			}
		})
	}
}
