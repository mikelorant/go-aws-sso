package internal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go/aws/credentials"
	. "github.com/theurichde/go-aws-sso/pkg/sso"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestConsoleEndpointsForRegion(t *testing.T) {
	tests := []struct {
		name        string
		region      string
		wantSignin  string
		wantConsole string
		wantSignout string
	}{
		{
			name:        "commercial region",
			region:      "us-east-1",
			wantSignin:  "https://signin.aws.amazon.com/federation",
			wantConsole: "https://console.aws.amazon.com",
			wantSignout: "https://signin.aws.amazon.com/oauth?Action=logout&redirect_uri=https://aws.amazon.com",
		},
		{
			name:        "empty region defaults to commercial",
			region:      "",
			wantSignin:  "https://signin.aws.amazon.com/federation",
			wantConsole: "https://console.aws.amazon.com",
			wantSignout: "https://signin.aws.amazon.com/oauth?Action=logout&redirect_uri=https://aws.amazon.com",
		},
		{
			name:        "govcloud region",
			region:      "us-gov-west-1",
			wantSignin:  "https://signin.amazonaws-us-gov.com/federation",
			wantConsole: "https://console.amazonaws-us-gov.com",
			wantSignout: "https://signin.amazonaws-us-gov.com/oauth?Action=logout&redirect_uri=https://amazonaws-us-gov.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := consoleEndpointsForRegion(tt.region)
			if got.signinURI != tt.wantSignin {
				t.Errorf("signinURI = %q, want %q", got.signinURI, tt.wantSignin)
			}
			if got.consoleURI != tt.wantConsole {
				t.Errorf("consoleURI = %q, want %q", got.consoleURI, tt.wantConsole)
			}
			if got.signoutURI != tt.wantSignout {
				t.Errorf("signoutURI = %q, want %q", got.signoutURI, tt.wantSignout)
			}

			logoutURI, err := GetConsoleURI(credentials.Value{}, tt.region, "ec2", true)
			if err != nil {
				t.Fatalf("GetConsoleURI logout returned error: %v", err)
			}
			if logoutURI != tt.wantSignout {
				t.Errorf("logout URI = %q, want %q", logoutURI, tt.wantSignout)
			}
		})
	}
}

func TestGetConsoleURIWithClient(t *testing.T) {
	creds := credentials.Value{
		AccessKeyID:     "AKIAEXAMPLE123",
		SecretAccessKey: "super-secret-access-key",
		SessionToken:    "super-secret-session-token",
	}

	tests := []struct {
		name           string
		region         string
		service        string
		consoleBase    string
		wantService    string
		wantDestPrefix string
	}{
		{
			name:           "default service commercial",
			region:         "ap-southeast-2",
			service:        "",
			consoleBase:    "https://console.aws.amazon.com",
			wantService:    "console",
			wantDestPrefix: "https://console.aws.amazon.com/console/home?region=ap-southeast-2",
		},
		{
			name:           "custom service trimmed slashes",
			region:         "us-gov-west-1",
			service:        " /ec2/ ",
			consoleBase:    "https://console.amazonaws-us-gov.com",
			wantService:    "ec2",
			wantDestPrefix: "https://console.amazonaws-us-gov.com/ec2/home?region=us-gov-west-1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			core, recordedLogs := observer.New(zap.DebugLevel)
			prevLogger := zap.ReplaceGlobals(zap.New(core))
			defer prevLogger()

			const fakeToken = "fake+signin/token=abc"
			var gotAction string
			var gotSession consoleSessionPayload

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotAction = r.URL.Query().Get("Action")
				sessionRaw := r.URL.Query().Get("Session")
				if err := json.Unmarshal([]byte(sessionRaw), &gotSession); err != nil {
					t.Errorf("failed to decode Session JSON: %v", err)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"SigninToken":"` + fakeToken + `"}`))
			}))
			defer srv.Close()

			endpoints := ConsoleEndpoints{
				signinURI:  srv.URL + "/federation",
				consoleURI: tt.consoleBase,
				signoutURI: srv.URL + "/logout",
			}

			gotURI, err := getConsoleURIWithClient(context.Background(), srv.Client(), endpoints, creds, tt.region, tt.service, false)
			if err != nil {
				t.Fatalf("getConsoleURIWithClient failed: %v", err)
			}

			if gotAction != "getSigninToken" {
				t.Errorf("Action = %q, want %q", gotAction, "getSigninToken")
			}
			if gotSession.SessionID != creds.AccessKeyID || gotSession.SessionKey != creds.SecretAccessKey || gotSession.SessionToken != creds.SessionToken {
				t.Errorf("unexpected Session payload fields: %+v", gotSession)
			}

			parsed, err := url.Parse(gotURI)
			if err != nil {
				t.Fatalf("failed to parse returned login URL: %v", err)
			}
			if !strings.HasPrefix(gotURI, endpoints.signinURI+"?") {
				t.Errorf("login URL prefix mismatch: %q", gotURI)
			}
			q := parsed.Query()
			if q.Get("Action") != "login" {
				t.Errorf("login Action = %q, want login", q.Get("Action"))
			}
			if q.Get("Issuer") != consoleIssuer {
				t.Errorf("Issuer = %q, want %q", q.Get("Issuer"), consoleIssuer)
			}
			if q.Get("Destination") != tt.wantDestPrefix {
				t.Errorf("Destination = %q, want %q", q.Get("Destination"), tt.wantDestPrefix)
			}
			if q.Get("SigninToken") != fakeToken {
				t.Errorf("SigninToken = %q, want %q", q.Get("SigninToken"), fakeToken)
			}

			// Verify debug logs never contain credentials, token, or login URL.
			for _, entry := range recordedLogs.All() {
				msg := entry.Message
				for _, secret := range []string{creds.SecretAccessKey, creds.SessionToken, fakeToken, "SigninToken=", "Session="} {
					if strings.Contains(msg, secret) {
						t.Errorf("log message leaked sensitive value %q: %s", secret, msg)
					}
				}
			}
		})
	}
}

func TestGetConsoleURIWithClientErrors(t *testing.T) {
	validCreds := credentials.Value{
		AccessKeyID:     "AKIAEXAMPLE123",
		SecretAccessKey: "super-secret-access-key",
		SessionToken:    "super-secret-session-token",
	}

	t.Run("missing region", func(t *testing.T) {
		_, err := getConsoleURIWithClient(context.Background(), nil, consoleEndpointsForRegion(""), validCreds, "  ", "console", false)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "region") {
			t.Fatalf("expected region error, got %v", err)
		}
	})

	t.Run("missing access key", func(t *testing.T) {
		_, err := getConsoleURIWithClient(context.Background(), nil, consoleEndpointsForRegion("us-east-1"), credentials.Value{SecretAccessKey: "secret"}, "us-east-1", "console", false)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "access key") {
			t.Fatalf("expected missing credentials error, got %v", err)
		}
	})

	t.Run("missing secret key", func(t *testing.T) {
		_, err := getConsoleURIWithClient(context.Background(), nil, consoleEndpointsForRegion("us-east-1"), credentials.Value{AccessKeyID: "AKIA"}, "us-east-1", "console", false)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "secret") {
			t.Fatalf("expected missing secret key error, got %v", err)
		}
	})

	t.Run("http 500 omits body and secrets", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("sensitive-body-detail"))
		}))
		defer srv.Close()

		endpoints := ConsoleEndpoints{signinURI: srv.URL + "/federation", consoleURI: "https://console.aws.amazon.com"}
		_, err := getConsoleURIWithClient(context.Background(), srv.Client(), endpoints, validCreds, "us-east-1", "ec2", false)
		if err == nil {
			t.Fatal("expected error for HTTP 500")
		}
		if !strings.Contains(err.Error(), "500") {
			t.Errorf("expected HTTP status 500 in error, got %v", err)
		}
		for _, forbidden := range []string{"sensitive-body-detail", validCreds.SecretAccessKey, validCreds.SessionToken, "Session="} {
			if strings.Contains(err.Error(), forbidden) {
				t.Errorf("error leaked %q: %v", forbidden, err)
			}
		}
	})

	t.Run("empty signin token", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"SigninToken":""}`))
		}))
		defer srv.Close()

		endpoints := ConsoleEndpoints{signinURI: srv.URL + "/federation", consoleURI: "https://console.aws.amazon.com"}
		_, err := getConsoleURIWithClient(context.Background(), srv.Client(), endpoints, validCreds, "us-east-1", "ec2", false)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "empty") {
			t.Fatalf("expected empty token error, got %v", err)
		}
	})

	t.Run("invalid json omits body", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("not-json-secret"))
		}))
		defer srv.Close()

		endpoints := ConsoleEndpoints{signinURI: srv.URL + "/federation", consoleURI: "https://console.aws.amazon.com"}
		_, err := getConsoleURIWithClient(context.Background(), srv.Client(), endpoints, validCreds, "us-east-1", "ec2", false)
		if err == nil {
			t.Fatal("expected decode error")
		}
		if strings.Contains(err.Error(), "not-json-secret") {
			t.Errorf("error leaked response body: %v", err)
		}
	})

	t.Run("network error omits request URL and secrets", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		closedURL := srv.URL
		srv.Close()

		endpoints := ConsoleEndpoints{signinURI: closedURL + "/federation", consoleURI: "https://console.aws.amazon.com"}
		_, err := getConsoleURIWithClient(context.Background(), srv.Client(), endpoints, validCreds, "us-east-1", "ec2", false)
		if err == nil {
			t.Fatal("expected network error")
		}
		for _, forbidden := range []string{validCreds.SecretAccessKey, validCreds.SessionToken, "Session="} {
			if strings.Contains(err.Error(), forbidden) {
				t.Errorf("error leaked %q: %v", forbidden, err)
			}
		}
	})
}

func TestOpenConsole(t *testing.T) {
	const fakeLoginURL = "https://signin.aws.amazon.com/federation?Action=login&SigninToken=secret-token"

	t.Run("print only skips openURL and prints URL", func(t *testing.T) {
		prevConfig := Config
		Config = RuntimeConfig{Headless: false}
		defer func() { Config = prevConfig }()

		var out bytes.Buffer
		opened := false
		err := openConsoleWithDeps(
			&out,
			ConsoleOptions{Service: "ec2", Region: "us-east-1", PrintOnly: true},
			func(string) error {
				opened = true
				return nil
			},
			func(profile, regionOverride string) (credentials.Value, string, error) {
				return credentials.Value{AccessKeyID: "AKIA", SecretAccessKey: "SECRET"}, "us-east-1", nil
			},
			func(string, string) string { t.Fatal("resolveRegion should not be called for login"); return "" },
			func(creds credentials.Value, region, service string, logout bool) (string, error) {
				return fakeLoginURL, nil
			},
		)
		if err != nil {
			t.Fatalf("openConsoleWithDeps failed: %v", err)
		}
		if opened {
			t.Error("expected openURL not to be called when PrintOnly is true")
		}
		if strings.TrimSpace(out.String()) != fakeLoginURL {
			t.Errorf("output = %q, want %q", out.String(), fakeLoginURL)
		}
	})

	t.Run("browser error falls back to printing URL without logging token", func(t *testing.T) {
		prevConfig := Config
		Config = RuntimeConfig{Headless: false}
		defer func() { Config = prevConfig }()

		core, recordedLogs := observer.New(zap.DebugLevel)
		prevLogger := zap.ReplaceGlobals(zap.New(core))
		defer prevLogger()

		prevStderr := os.Stderr
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stderr = w
		defer func() { os.Stderr = prevStderr }()

		var out bytes.Buffer
		runErr := openConsoleWithDeps(
			&out,
			ConsoleOptions{Service: "ec2", Region: "us-east-1"},
			func(uri string) error {
				return errors.New("browser unavailable")
			},
			func(string, string) (credentials.Value, string, error) {
				return credentials.Value{AccessKeyID: "AKIA", SecretAccessKey: "SECRET"}, "us-east-1", nil
			},
			func(string, string) string { return "" },
			func(credentials.Value, string, string, bool) (string, error) {
				return fakeLoginURL, nil
			},
		)

		_ = w.Close()
		os.Stderr = prevStderr
		stderrBytes, _ := io.ReadAll(r)
		_ = r.Close()

		if runErr != nil {
			t.Fatalf("expected fallback to succeed, got %v", runErr)
		}
		if out.String() != fakeLoginURL+"\n" {
			t.Errorf("output = %q, want raw URL %q", out.String(), fakeLoginURL+"\n")
		}
		if recordedLogs.Len() != 0 {
			t.Errorf("expected no zap logs for non-TTY fallback, got %v", recordedLogs.All())
		}
		stderrStr := string(stderrBytes)
		if !strings.Contains(stderrStr, "browser unavailable") {
			t.Errorf("expected stderr warning with browser error, got %q", stderrStr)
		}
		if strings.Contains(stderrStr, "secret-token") || strings.Contains(stderrStr, fakeLoginURL) {
			t.Errorf("stderr warning leaked console URL or token: %s", stderrStr)
		}
	})

	t.Run("headless mode skips openURL and prints URL", func(t *testing.T) {
		prevConfig := Config
		Config = RuntimeConfig{Headless: true}
		defer func() { Config = prevConfig }()

		var out bytes.Buffer
		opened := false
		err := openConsoleWithDeps(
			&out,
			ConsoleOptions{Service: "s3", Region: "us-west-2"},
			func(string) error {
				opened = true
				return nil
			},
			func(string, string) (credentials.Value, string, error) {
				return credentials.Value{AccessKeyID: "AKIA", SecretAccessKey: "SECRET"}, "us-west-2", nil
			},
			func(string, string) string { return "" },
			func(credentials.Value, string, string, bool) (string, error) {
				return fakeLoginURL, nil
			},
		)
		if err != nil {
			t.Fatalf("openConsoleWithDeps failed: %v", err)
		}
		if opened {
			t.Error("expected openURL not to be called in headless mode")
		}
		if strings.TrimSpace(out.String()) != fakeLoginURL {
			t.Errorf("output = %q, want %q", out.String(), fakeLoginURL)
		}
	})

	t.Run("logout skips credential resolution", func(t *testing.T) {
		prevConfig := Config
		Config = RuntimeConfig{Headless: false}
		defer func() { Config = prevConfig }()

		var out bytes.Buffer
		var gotRegion string
		var gotLogout bool
		const govLogout = "https://signin.amazonaws-us-gov.com/oauth?Action=logout&redirect_uri=https://amazonaws-us-gov.com"

		err := openConsoleWithDeps(
			&out,
			ConsoleOptions{Profile: "gov", Region: "us-gov-west-1", PrintOnly: true, Logout: true},
			func(string) error { t.Fatal("openURL should not be called"); return nil },
			func(string, string) (credentials.Value, string, error) {
				t.Fatal("resolveSession must not be called for logout")
				return credentials.Value{}, "", nil
			},
			func(profile, regionOverride string) string {
				if profile != "gov" || regionOverride != "us-gov-west-1" {
					t.Errorf("unexpected resolveRegion args: profile=%q region=%q", profile, regionOverride)
				}
				return regionOverride
			},
			func(creds credentials.Value, region, service string, logout bool) (string, error) {
				gotRegion = region
				gotLogout = logout
				return GetConsoleURI(creds, region, service, logout)
			},
		)
		if err != nil {
			t.Fatalf("openConsoleWithDeps logout failed: %v", err)
		}
		if !gotLogout || gotRegion != "us-gov-west-1" {
			t.Errorf("got logout=%t region=%q, want logout=true region=us-gov-west-1", gotLogout, gotRegion)
		}
		if strings.TrimSpace(out.String()) != govLogout {
			t.Errorf("output = %q, want %q", out.String(), govLogout)
		}
	})
}
