package internal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/credentials"
	"github.com/aws/aws-sdk-go/aws/session"
	. "github.com/theurichde/go-aws-sso/pkg/sso"
	"go.uber.org/zap"
)

const (
	defaultConsoleService = "console"
	consoleIssuer         = "https://github.com/theurichde/go-aws-sso"
	defaultConsoleTimeout = 15 * time.Second
)

// ConsoleOptions configures how the AWS Management Console URL is built and opened.
type ConsoleOptions struct {
	Service   string
	Region    string
	Profile   string
	PrintOnly bool
	Logout    bool
}

// ConsoleEndpoints holds the federation and console base URLs for an AWS partition.
type ConsoleEndpoints struct {
	signinURI  string
	consoleURI string
	signoutURI string
}

type consoleSessionPayload struct {
	SessionID    string `json:"sessionId"`
	SessionKey   string `json:"sessionKey"`
	SessionToken string `json:"sessionToken"`
}

type consoleSigninTokenResponse struct {
	SigninToken string `json:"SigninToken"`
}

func consoleEndpointsForRegion(region string) ConsoleEndpoints {
	if strings.HasPrefix(strings.TrimSpace(region), "us-gov-") {
		return ConsoleEndpoints{
			signinURI:  "https://signin.amazonaws-us-gov.com/federation",
			consoleURI: "https://console.amazonaws-us-gov.com",
			signoutURI: "https://signin.amazonaws-us-gov.com/oauth?Action=logout&redirect_uri=https://amazonaws-us-gov.com",
		}
	}
	return ConsoleEndpoints{
		signinURI:  "https://signin.aws.amazon.com/federation",
		consoleURI: "https://console.aws.amazon.com",
		signoutURI: "https://signin.aws.amazon.com/oauth?Action=logout&redirect_uri=https://aws.amazon.com",
	}
}

func normalizeConsoleService(service string) string {
	normalized := strings.Trim(strings.TrimSpace(service), "/")
	if normalized == "" {
		return defaultConsoleService
	}
	return normalized
}

// GetConsoleURI builds a federated AWS Management Console login URL or logout URL.
func GetConsoleURI(creds credentials.Value, region, service string, logout bool) (string, error) {
	httpClient := &http.Client{Timeout: defaultConsoleTimeout}
	endpoints := consoleEndpointsForRegion(region)
	return getConsoleURIWithClient(context.Background(), httpClient, endpoints, creds, region, service, logout)
}

func getConsoleURIWithClient(
	ctx context.Context,
	httpClient *http.Client,
	endpoints ConsoleEndpoints,
	creds credentials.Value,
	region, service string,
	logout bool,
) (string, error) {
	region = strings.TrimSpace(region)
	service = normalizeConsoleService(service)
	zap.S().Debugf("building console URI: service=%s region=%s logout=%t", service, region, logout)

	if logout {
		return endpoints.signoutURI, nil
	}
	if region == "" {
		return "", errors.New("AWS region is required to open the console; pass --region or configure a region in your AWS profile")
	}
	if strings.TrimSpace(creds.AccessKeyID) == "" || strings.TrimSpace(creds.SecretAccessKey) == "" {
		return "", errors.New("AWS credentials are missing access key ID or secret access key")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultConsoleTimeout}
	}

	sessionJSON, err := json.Marshal(consoleSessionPayload{
		SessionID:    creds.AccessKeyID,
		SessionKey:   creds.SecretAccessKey,
		SessionToken: creds.SessionToken,
	})
	if err != nil {
		return "", errors.New("failed to encode AWS session payload for console federation")
	}

	tokenURL := fmt.Sprintf("%s?Action=getSigninToken&Session=%s", endpoints.signinURI, url.QueryEscape(string(sessionJSON)))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tokenURL, nil)
	if err != nil {
		return "", errors.New("failed to create console signin token request")
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		// Unwrap *url.Error so the request URL containing the Session JSON is never surfaced.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			return "", fmt.Errorf("failed to request console signin token: %s: %w", urlErr.Op, urlErr.Err)
		}
		return "", errors.New("failed to request console signin token")
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("failed to request console signin token: unexpected HTTP status %d", resp.StatusCode)
	}

	var tokenResp consoleSigninTokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return "", errors.New("failed to decode console signin token response")
	}
	if strings.TrimSpace(tokenResp.SigninToken) == "" {
		return "", errors.New("console signin token response was empty")
	}

	destination := fmt.Sprintf("%s/%s/home?region=%s", endpoints.consoleURI, service, url.QueryEscape(region))
	loginURL := fmt.Sprintf(
		"%s?Action=login&Issuer=%s&Destination=%s&SigninToken=%s",
		endpoints.signinURI,
		url.QueryEscape(consoleIssuer),
		url.QueryEscape(destination),
		url.QueryEscape(tokenResp.SigninToken),
	)
	return loginURL, nil
}

// ResolveConsoleSession loads AWS credentials and region using the standard AWS SDK chain.
func ResolveConsoleSession(profile, regionOverride string) (credentials.Value, string, error) {
	sessionOpts := session.Options{
		SharedConfigState: session.SharedConfigEnable,
	}
	if p := strings.TrimSpace(profile); p != "" {
		sessionOpts.Profile = p
	}
	if r := strings.TrimSpace(regionOverride); r != "" {
		sessionOpts.Config.Region = aws.String(r)
	}

	sess, err := session.NewSessionWithOptions(sessionOpts)
	if err != nil {
		return credentials.Value{}, "", fmt.Errorf("failed to create AWS session: %w", err)
	}

	creds, err := sess.Config.Credentials.Get()
	if err != nil {
		return credentials.Value{}, "", fmt.Errorf("failed to resolve AWS credentials: %w", err)
	}
	return creds, aws.StringValue(sess.Config.Region), nil
}

func resolveConsoleRegion(profile, regionOverride string) string {
	if r := strings.TrimSpace(regionOverride); r != "" {
		return r
	}
	sessionOpts := session.Options{
		SharedConfigState: session.SharedConfigEnable,
	}
	if p := strings.TrimSpace(profile); p != "" {
		sessionOpts.Profile = p
	}
	sess, err := session.NewSessionWithOptions(sessionOpts)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(aws.StringValue(sess.Config.Region))
}

func writerIsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// OpenConsole resolves AWS console URL (login or logout) and opens it in a browser or prints it.
func OpenConsole(out io.Writer, opts ConsoleOptions, openURL func(string) error) error {
	if openURL == nil {
		openURL = OpenURLInBrowser
	}
	return openConsoleWithDeps(out, opts, openURL, ResolveConsoleSession, resolveConsoleRegion, GetConsoleURI)
}

func openConsoleWithDeps(
	out io.Writer,
	opts ConsoleOptions,
	openURL func(string) error,
	resolveSession func(profile, regionOverride string) (credentials.Value, string, error),
	resolveRegion func(profile, regionOverride string) string,
	getURI func(creds credentials.Value, region, service string, logout bool) (string, error),
) error {
	if out == nil {
		out = os.Stdout
	}

	var (
		creds  credentials.Value
		region string
		err    error
	)

	if opts.Logout {
		region = resolveRegion(opts.Profile, opts.Region)
	} else {
		creds, region, err = resolveSession(opts.Profile, opts.Region)
		if err != nil {
			return err
		}
	}

	uri, err := getURI(creds, region, opts.Service, opts.Logout)
	if err != nil {
		return err
	}

	var openErr error
	if !opts.PrintOnly && !Config.Headless {
		openErr = openURL(uri)
		if openErr != nil {
			if writerIsTerminal(out) {
				zap.S().Warnf("Failed to open browser: %v", openErr)
			} else {
				fmt.Fprintf(os.Stderr, "Warning: failed to open browser: %v\n", openErr)
			}
		}
	}

	if opts.PrintOnly || Config.Headless || openErr != nil {
		if writerIsTerminal(out) {
			fmt.Fprintf(out, "Open the following URL in your browser: %s\n", uri)
		} else {
			fmt.Fprintln(out, uri)
		}
	}
	return nil
}
