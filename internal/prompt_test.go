package internal

import (
	"bytes"
	"errors"
	"io"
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
