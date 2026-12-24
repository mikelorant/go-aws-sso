package internal

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/chzyer/readline"
	"github.com/lithammer/fuzzysearch/fuzzy"
	"github.com/manifoldco/promptui"
)

var ErrSwitchPortal = errors.New("switch portal")

type Prompt interface {
	Select(label string, toSelect []string, searcher func(input string, index int) bool) (index int, value string)
	Prompt(label string, dfault string) string
}

type PortalTabSelector interface {
	SelectOrSwitchPortal(label string, toSelect []string, searcher func(input string, index int) bool) (index int, value string, err error)
}

type Prompter struct {
}

type noBellStdout struct{}

func (n *noBellStdout) Write(p []byte) (int, error) {
	if len(p) == 1 && p[0] == readline.CharBell {
		return 0, nil
	}
	return readline.Stdout.Write(p)
}

func (n *noBellStdout) Close() error {
	return readline.Stdout.Close()
}

var NoBellStdout = &noBellStdout{}

func (p Prompter) Select(label string, toSelect []string, searcher func(input string, index int) bool) (int, string) {
	prompt := promptui.Select{
		Label:             label,
		Items:             toSelect,
		Size:              20,
		Searcher:          searcher,
		StartInSearchMode: true,
		Stdout:            NoBellStdout,
	}

	index, value, err := prompt.Run()
	check(err)
	return index, value
}

type tabInterceptReadCloser struct {
	r          io.Reader
	tabPressed atomic.Bool
}

func newTabInterceptReadCloser(r io.Reader) *tabInterceptReadCloser {
	return &tabInterceptReadCloser{r: r}
}

func (t *tabInterceptReadCloser) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	for i := 0; i < n; i++ {
		if p[i] == readline.CharTab {
			t.tabPressed.Store(true)
			p[i] = readline.CharInterrupt
			return i + 1, nil
		}
	}
	return n, err
}

func (t *tabInterceptReadCloser) Close() error {
	return nil
}

func (t *tabInterceptReadCloser) TabPressed() bool {
	return t.tabPressed.Load()
}

type tabAwareStdout struct {
	w          io.WriteCloser
	tabPressed *atomic.Bool
	mu         sync.Mutex
	curY       int
}

func newTabAwareStdout(w io.WriteCloser, tabPressed *atomic.Bool) *tabAwareStdout {
	return &tabAwareStdout{
		w:          w,
		tabPressed: tabPressed,
	}
}

func (t *tabAwareStdout) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	// Drop all writes once Tab is pressed so readline's racing listener.OnChange cannot redraw stale selector lines.
	if t.tabPressed.Load() {
		return len(p), nil
	}
	n, err := t.w.Write(p)
	if n > 0 {
		t.curY = updateCursorY(t.curY, p[:n])
	}
	return n, err
}

func (t *tabAwareStdout) Close() error {
	return nil
}

func (t *tabAwareStdout) CleanupOnTab() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.curY > 0 {
		fmt.Fprintf(t.w, "\r\033[%dA\033[J\033[?25h", t.curY)
	} else {
		fmt.Fprint(t.w, "\r\033[J\033[?25h")
	}
	t.curY = 0
}

func updateCursorY(curY int, p []byte) int {
	for i := 0; i < len(p); i++ {
		if p[i] == '\n' {
			curY++
			continue
		}
		if p[i] == '\033' && i+1 < len(p) && p[i+1] == '[' {
			j := i + 2
			n := 0
			hasDigits := false
			for j < len(p) && p[j] >= '0' && p[j] <= '9' {
				n = n*10 + int(p[j]-'0')
				hasDigits = true
				j++
			}
			if j < len(p) && (p[j] == 'A' || p[j] == 'B') {
				if !hasDigits {
					n = 1
				}
				if p[j] == 'A' {
					curY -= n
					if curY < 0 {
						curY = 0
					}
				} else {
					curY += n
				}
				i = j
			}
		}
	}
	return curY
}

func (p Prompter) SelectOrSwitchPortal(label string, toSelect []string, searcher func(input string, index int) bool) (int, string, error) {
	wrapper := newTabInterceptReadCloser(os.Stdin)
	out := newTabAwareStdout(NoBellStdout, &wrapper.tabPressed)
	prompt := promptui.Select{
		Label:             label,
		Items:             toSelect,
		Size:              20,
		Searcher:          searcher,
		StartInSearchMode: true,
		Stdout:            out,
		Stdin:             wrapper,
	}

	index, value, err := prompt.Run()
	if errors.Is(err, promptui.ErrInterrupt) && wrapper.TabPressed() {
		out.CleanupOnTab()
		return 0, "", ErrSwitchPortal
	}
	if err != nil {
		check(err)
	}
	return index, value, nil
}

func FormatPortalTabLine(portalNames []string, activePortal string) string {
	formatted := make([]string, len(portalNames))
	for i, name := range portalNames {
		if name == activePortal {
			formatted[i] = "[" + name + "]"
		} else {
			formatted[i] = name
		}
	}
	return "Portal: " + strings.Join(formatted, "  ")
}

func NextPortalName(portalNames []string, current string) string {
	if len(portalNames) == 0 {
		return ""
	}
	for i, name := range portalNames {
		if name == current {
			return portalNames[(i+1)%len(portalNames)]
		}
	}
	return portalNames[0]
}

func (p Prompter) Prompt(label string, dfault string) string {
	prompt := promptui.Prompt{
		Label:     label,
		Default:   dfault,
		AllowEdit: false,
	}
	val, err := prompt.Run()
	check(err)
	return val
}

func fuzzySearchWithPrefixAnchor(itemsToSelect []string, linePrefix string) func(input string, index int) bool {
	return func(input string, index int) bool {
		role := itemsToSelect[index]

		if strings.HasPrefix(input, linePrefix) {
			if strings.HasPrefix(role, input) {
				return true
			}
			return false
		} else {
			if fuzzy.MatchFold(input, role) {
				return true
			}
		}
		return false
	}
}
