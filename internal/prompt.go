package internal

import (
	"errors"
	"io"
	"os"
	"strings"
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

func (p Prompter) SelectOrSwitchPortal(label string, toSelect []string, searcher func(input string, index int) bool) (int, string, error) {
	wrapper := newTabInterceptReadCloser(os.Stdin)
	prompt := promptui.Select{
		Label:             label,
		Items:             toSelect,
		Size:              20,
		Searcher:          searcher,
		StartInSearchMode: true,
		Stdout:            NoBellStdout,
		Stdin:             wrapper,
	}

	index, value, err := prompt.Run()
	if errors.Is(err, promptui.ErrInterrupt) && wrapper.TabPressed() {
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
