package internal

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/service/sso"
	"github.com/aws/aws-sdk-go/service/sso/ssoiface"
	. "github.com/theurichde/go-aws-sso/pkg/sso"
)

type stubSSOListAccounts struct {
	ssoiface.SSOAPI
	accounts []*sso.AccountInfo
}

func (s stubSSOListAccounts) ListAccounts(_ *sso.ListAccountsInput) (*sso.ListAccountsOutput, error) {
	return &sso.ListAccountsOutput{AccountList: s.accounts}, nil
}

type stubTabPrompt struct {
	selectCalls    int
	selectTabCalls int
	selectIndex    int
	tabErr         error
}

func (p *stubTabPrompt) Select(_ string, _ []string, _ func(input string, index int) bool) (int, string) {
	p.selectCalls++
	return p.selectIndex, ""
}

func (p *stubTabPrompt) Prompt(_ string, _ string) string {
	return ""
}

func (p *stubTabPrompt) SelectOrSwitchPortal(_ string, _ []string, _ func(input string, index int) bool) (int, string, error) {
	p.selectTabCalls++
	if p.tabErr != nil {
		return 0, "", p.tabErr
	}
	return p.selectIndex, "", nil
}

type stubPlainPrompt struct {
	selectCalls int
	selectIndex int
}

func (p *stubPlainPrompt) Select(_ string, _ []string, _ func(input string, index int) bool) (int, string) {
	p.selectCalls++
	return p.selectIndex, ""
}

func (p *stubPlainPrompt) Prompt(_ string, _ string) string {
	return ""
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	defer func() { os.Stdout = orig }()

	fn()

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	return buf.String()
}

func TestRetrieveAccountInfoWithPortalSwitch(t *testing.T) {
	client := stubSSOListAccounts{
		accounts: []*sso.AccountInfo{
			{AccountId: aws.String("222222222222"), AccountName: aws.String("beta")},
			{AccountId: aws.String("111111111111"), AccountName: aws.String("alpha")},
		},
	}
	info := ClientInformation{AccessToken: "token"}

	t.Run("multi-portal returns switchPortal true on ErrSwitchPortal", func(t *testing.T) {
		sel := &stubTabPrompt{tabErr: ErrSwitchPortal}
		var acct *sso.AccountInfo
		var switched bool

		out := captureStdout(t, func() {
			var awsErr error
			acct, awsErr, switched = RetrieveAccountInfoWithPortalSwitch(info, client, sel, []string{"nine", "streamco"}, "nine")
			if awsErr != nil {
				t.Fatalf("unexpected awsErr: %v", awsErr)
			}
		})

		if !switched {
			t.Fatal("expected switchPortal == true")
		}
		if acct != nil {
			t.Fatalf("expected nil account on switch, got %+v", acct)
		}
		if sel.selectTabCalls != 1 || sel.selectCalls != 0 {
			t.Fatalf("calls: tab=%d select=%d, want tab=1 select=0", sel.selectTabCalls, sel.selectCalls)
		}
		if !strings.Contains(out, "Portal: [nine]  streamco") {
			t.Errorf("expected portal tab line in output, got %q", out)
		}
	})

	t.Run("single-portal behaves identically without Portal line or Tab hint", func(t *testing.T) {
		sel := &stubTabPrompt{selectIndex: 0}
		var acct *sso.AccountInfo
		var switched bool

		out := captureStdout(t, func() {
			var awsErr error
			acct, awsErr, switched = RetrieveAccountInfoWithPortalSwitch(info, client, sel, []string{"nine"}, "nine")
			if awsErr != nil {
				t.Fatalf("unexpected awsErr: %v", awsErr)
			}
		})

		if switched {
			t.Fatal("expected switchPortal == false")
		}
		if acct == nil || aws.StringValue(acct.AccountName) != "alpha" {
			t.Fatalf("expected sorted first account 'alpha', got %+v", acct)
		}
		if sel.selectCalls != 1 || sel.selectTabCalls != 0 {
			t.Fatalf("calls: select=%d tab=%d, want select=1 tab=0", sel.selectCalls, sel.selectTabCalls)
		}
		if strings.Contains(out, "Portal:") {
			t.Errorf("single-portal output must not contain Portal: line, got %q", out)
		}
		if strings.Contains(out, "Tab") {
			t.Errorf("single-portal output must not contain Tab hint, got %q", out)
		}
		if !strings.Contains(out, "Hint: fuzzy search supported. To choose one account directly just enter #{Int}.") {
			t.Errorf("expected single-portal hint line, got %q", out)
		}
	})

	t.Run("multi-portal falls back to Select for non-PortalTabSelector Prompt", func(t *testing.T) {
		sel := &stubPlainPrompt{selectIndex: 1}
		var acct *sso.AccountInfo
		var switched bool

		out := captureStdout(t, func() {
			var awsErr error
			acct, awsErr, switched = RetrieveAccountInfoWithPortalSwitch(info, client, sel, []string{"nine", "streamco"}, "nine")
			if awsErr != nil {
				t.Fatalf("unexpected awsErr: %v", awsErr)
			}
		})

		if switched {
			t.Fatal("expected switchPortal == false")
		}
		if acct == nil || aws.StringValue(acct.AccountName) != "beta" {
			t.Fatalf("expected sorted account 'beta', got %+v", acct)
		}
		if sel.selectCalls != 1 {
			t.Fatalf("Select calls = %d, want 1", sel.selectCalls)
		}
		if !strings.Contains(out, "Portal: [nine]  streamco") {
			t.Errorf("expected portal tab line in output, got %q", out)
		}
	})
}
