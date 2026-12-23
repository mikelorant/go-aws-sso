package internal

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go/service/sso"
	"github.com/aws/aws-sdk-go/service/sso/ssoiface"
	"github.com/aws/aws-sdk-go/service/ssooidc"
	"github.com/aws/aws-sdk-go/service/ssooidc/ssooidciface"
	. "github.com/theurichde/go-aws-sso/pkg/sso"
	"github.com/urfave/cli/v2"
)

type mockSSOOIDCClient struct {
	ssooidciface.SSOOIDCAPI
	CreateTokenOutput              ssooidc.CreateTokenOutput
	RegisterClientOutput           ssooidc.RegisterClientOutput
	StartDeviceAuthorizationOutput ssooidc.StartDeviceAuthorizationOutput
}

func (m mockSSOOIDCClient) CreateToken(_ *ssooidc.CreateTokenInput) (*ssooidc.CreateTokenOutput, error) {
	return &m.CreateTokenOutput, nil
}

func (m mockSSOOIDCClient) StartDeviceAuthorization(_ *ssooidc.StartDeviceAuthorizationInput) (*ssooidc.StartDeviceAuthorizationOutput, error) {
	return &m.StartDeviceAuthorizationOutput, nil
}

func (m mockSSOOIDCClient) RegisterClient(*ssooidc.RegisterClientInput) (*ssooidc.RegisterClientOutput, error) {
	return &m.RegisterClientOutput, nil
}

type mockSSOClient struct {
	ssoiface.SSOAPI
	GetRoleCredentialsOutput sso.GetRoleCredentialsOutput
	ListAccountRolesOutput   sso.ListAccountRolesOutput
	ListAccountsOutput       sso.ListAccountsOutput
}

func (m mockSSOClient) GetRoleCredentials(*sso.GetRoleCredentialsInput) (*sso.GetRoleCredentialsOutput, error) {
	return &m.GetRoleCredentialsOutput, nil
}

func TestAssumeDirectly(t *testing.T) {
	os.Remove(os.TempDir() + "/go-aws-sso.lock")
	temp, err := os.CreateTemp("", "go-aws-sso-assume-directly_")
	check(err)
	CredentialsFilePath = temp.Name()
	defer func(path string) {
		os.RemoveAll(path)
		os.Remove(os.TempDir() + "/go-aws-sso.lock")
	}(CredentialsFilePath)

	dummyInt := int64(132465)
	dummy := "dummy_assume_directly"
	accessToken := "AccessToken"

	ssoClient := mockSSOClient{
		SSOAPI: nil,
		GetRoleCredentialsOutput: sso.GetRoleCredentialsOutput{RoleCredentials: &sso.RoleCredentials{
			AccessKeyId:     &dummy,
			Expiration:      &dummyInt,
			SecretAccessKey: &dummy,
			SessionToken:    &dummy,
		}},
	}

	expires := int64(0)

	oidcClient := mockSSOOIDCClient{
		SSOOIDCAPI: nil,
		CreateTokenOutput: ssooidc.CreateTokenOutput{
			AccessToken: &accessToken,
		},
		RegisterClientOutput: ssooidc.RegisterClientOutput{
			AuthorizationEndpoint: &dummy,
			ClientId:              &dummy,
			ClientSecret:          &dummy,
			ClientSecretExpiresAt: &expires,
			TokenEndpoint:         &dummy,
		},
		StartDeviceAuthorizationOutput: ssooidc.StartDeviceAuthorizationOutput{
			DeviceCode:              &dummy,
			UserCode:                &dummy,
			VerificationUri:         &dummy,
			VerificationUriComplete: &dummy,
		},
	}

	flagSet := flag.NewFlagSet("test-set", flag.ContinueOnError)
	flagSet.String("start-url", "foobar", "")
	flagSet.String("region", "eu-central-1", "")
	flagSet.String("account-id", "123456", "")
	flagSet.String("role-name", "super-admin", "")
	flagSet.String("profile", "default", "")
	flagSet.Bool("persist", true, "")
	ctx := cli.NewContext(nil, flagSet, nil)

	AssumeDirectly(oidcClient, ssoClient, ctx)

	content, _ := os.ReadFile(CredentialsFilePath)
	got := string(content)
	want := "[default]\naws_access_key_id     = dummy_assume_directly\naws_secret_access_key = dummy_assume_directly\naws_session_token     = dummy_assume_directly\nregion                = eu-central-1\n"

	if got != want {
		t.Errorf("Got: %v, but wanted: %v", got, want)
	}

}

func TestAssumeDirectly_UsesActualCredentialExpiration(t *testing.T) {
	os.Remove(os.TempDir() + "/go-aws-sso.lock")
	temp, err := os.CreateTemp("", "go-aws-sso-assume-directly_")
	if err != nil {
		t.Fatalf("creating temp file: %v", err)
	}
	CredentialsFilePath = temp.Name()
	defer func(path string) {
		os.RemoveAll(path)
		os.Remove(os.TempDir() + "/go-aws-sso.lock")
	}(CredentialsFilePath)

	expirationUnixMs := time.Now().Add(2 * time.Hour).UnixMilli()
	expectedExpiration := time.Unix(expirationUnixMs/1000, 0).Format(time.RFC3339)

	dummy := "dummy_assume_directly"
	accessToken := "AccessToken"

	ssoClient := mockSSOClient{
		SSOAPI: nil,
		GetRoleCredentialsOutput: sso.GetRoleCredentialsOutput{RoleCredentials: &sso.RoleCredentials{
			AccessKeyId:     &dummy,
			Expiration:      &expirationUnixMs,
			SecretAccessKey: &dummy,
			SessionToken:    &dummy,
		}},
	}

	expires := int64(0)

	oidcClient := mockSSOOIDCClient{
		SSOOIDCAPI: nil,
		CreateTokenOutput: ssooidc.CreateTokenOutput{
			AccessToken: &accessToken,
		},
		RegisterClientOutput: ssooidc.RegisterClientOutput{
			AuthorizationEndpoint: &dummy,
			ClientId:              &dummy,
			ClientSecret:          &dummy,
			ClientSecretExpiresAt: &expires,
			TokenEndpoint:         &dummy,
		},
		StartDeviceAuthorizationOutput: ssooidc.StartDeviceAuthorizationOutput{
			DeviceCode:              &dummy,
			UserCode:                &dummy,
			VerificationUri:         &dummy,
			VerificationUriComplete: &dummy,
		},
	}

	flagSet := flag.NewFlagSet("test-set", flag.ContinueOnError)
	flagSet.String("start-url", "foobar", "")
	flagSet.String("region", "eu-central-1", "")
	flagSet.String("account-id", "123456", "")
	flagSet.String("role-name", "super-admin", "")
	flagSet.String("profile", "default", "")
	flagSet.Bool("persist", false, "")
	ctx := cli.NewContext(nil, flagSet, nil)

	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	AssumeDirectly(oidcClient, ssoClient, ctx)

	w.Close()
	os.Stdout = oldStdout

	var buf bytes.Buffer
	_, err = io.Copy(&buf, r)
	if err != nil {
		t.Fatalf("copying stdout: %v", err)
	}

	var creds CredentialProcessOutput
	err = json.Unmarshal(buf.Bytes(), &creds)
	if err != nil {
		t.Fatalf("unmarshaling credentials: %v", err)
	}

	if creds.Expiration != expectedExpiration {
		t.Errorf("Expiration = %v, want %v", creds.Expiration, expectedExpiration)
	}

	if creds.Version != 1 {
		t.Errorf("Version = %v, want 1", creds.Version)
	}
}

func TestAssumeDirectly_DoesNotPrintCredentialsToTerminal(t *testing.T) {
	os.Remove(os.TempDir() + "/go-aws-sso.lock")
	temp, err := os.CreateTemp("", "go-aws-sso-assume-directly_")
	if err != nil {
		t.Fatalf("creating temp file: %v", err)
	}
	CredentialsFilePath = temp.Name()
	defer func(path string) {
		os.RemoveAll(path)
		os.Remove(os.TempDir() + "/go-aws-sso.lock")
	}(CredentialsFilePath)

	oldIsTerminal := stdoutIsTerminal
	stdoutIsTerminal = func() bool { return true }
	defer func() { stdoutIsTerminal = oldIsTerminal }()

	dummyInt := int64(132465)
	dummy := "dummy_assume_directly"
	accessToken := "AccessToken"

	ssoClient := mockSSOClient{
		SSOAPI: nil,
		GetRoleCredentialsOutput: sso.GetRoleCredentialsOutput{RoleCredentials: &sso.RoleCredentials{
			AccessKeyId:     &dummy,
			Expiration:      &dummyInt,
			SecretAccessKey: &dummy,
			SessionToken:    &dummy,
		}},
	}

	expires := int64(0)

	oidcClient := mockSSOOIDCClient{
		SSOOIDCAPI: nil,
		CreateTokenOutput: ssooidc.CreateTokenOutput{
			AccessToken: &accessToken,
		},
		RegisterClientOutput: ssooidc.RegisterClientOutput{
			AuthorizationEndpoint: &dummy,
			ClientId:              &dummy,
			ClientSecret:          &dummy,
			ClientSecretExpiresAt: &expires,
			TokenEndpoint:         &dummy,
		},
		StartDeviceAuthorizationOutput: ssooidc.StartDeviceAuthorizationOutput{
			DeviceCode:              &dummy,
			UserCode:                &dummy,
			VerificationUri:         &dummy,
			VerificationUriComplete: &dummy,
		},
	}

	flagSet := flag.NewFlagSet("test-set", flag.ContinueOnError)
	flagSet.String("start-url", "foobar", "")
	flagSet.String("region", "eu-central-1", "")
	flagSet.String("account-id", "123456", "")
	flagSet.String("role-name", "super-admin", "")
	flagSet.String("profile", "default", "")
	flagSet.Bool("persist", false, "")
	ctx := cli.NewContext(nil, flagSet, nil)

	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	AssumeDirectly(oidcClient, ssoClient, ctx)

	w.Close()
	os.Stdout = oldStdout

	var buf bytes.Buffer
	_, err = io.Copy(&buf, r)
	if err != nil {
		t.Fatalf("copying stdout: %v", err)
	}

	if buf.Len() != 0 {
		t.Errorf("expected no credentials on terminal stdout, got: %q", buf.String())
	}

	content, _ := os.ReadFile(CredentialsFilePath)
	if !bytes.Contains(content, []byte("credential_process")) {
		t.Errorf("expected credential_process profile to be written, got: %q", string(content))
	}
}

func TestAssumeDirectlyForPortal_PinsIdentityInCredentialProcess(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("TMPDIR", t.TempDir())

	oldCredsPath := CredentialsFilePath
	CredentialsFilePath = filepath.Join(t.TempDir(), "credentials")
	defer func() { CredentialsFilePath = oldCredsPath }()

	oldIsTerminal := stdoutIsTerminal
	stdoutIsTerminal = func() bool { return false }
	defer func() { stdoutIsTerminal = oldIsTerminal }()

	expirationUnixMs := time.Now().Add(2 * time.Hour).UnixMilli()
	dummy := "dummy_portal"
	accessToken := "AccessToken"
	expires := int64(0)

	portal := PortalContext{
		Name:     "nine",
		StartURL: "https://nine.awsapps.com/start",
		Region:   "ap-southeast-2",
	}

	// Pre-populate portal-isolated cache to avoid opening a browser.
	WriteStructToFile(ClientInformation{
		StartUrl:             portal.StartURL,
		Region:               portal.Region,
		AccessToken:          accessToken,
		AccessTokenExpiresAt: time.Now().Add(time.Hour),
	}, PortalCacheFileDestination(portal.StartURL, portal.Region, "access-token"))

	ssoClient := mockSSOClient{
		GetRoleCredentialsOutput: sso.GetRoleCredentialsOutput{RoleCredentials: &sso.RoleCredentials{
			AccessKeyId:     &dummy,
			Expiration:      &expirationUnixMs,
			SecretAccessKey: &dummy,
			SessionToken:    &dummy,
		}},
	}
	oidcClient := mockSSOOIDCClient{
		CreateTokenOutput: ssooidc.CreateTokenOutput{AccessToken: &accessToken},
		RegisterClientOutput: ssooidc.RegisterClientOutput{
			ClientId:              &dummy,
			ClientSecret:          &dummy,
			ClientSecretExpiresAt: &expires,
		},
		StartDeviceAuthorizationOutput: ssooidc.StartDeviceAuthorizationOutput{
			DeviceCode:              &dummy,
			VerificationUriComplete: &dummy,
		},
	}

	configPath := filepath.Join(t.TempDir(), "config.yml")
	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("creating pipe: %v", err)
	}
	os.Stdout = w

	AssumeDirectlyForPortal(oidcClient, ssoClient, Time{}, portal, "036646201283", "read-only", "nine-dev", configPath, false, true)

	_ = w.Close()
	os.Stdout = oldStdout

	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatalf("reading stdout: %v", err)
	}

	var creds CredentialProcessOutput
	if err := json.Unmarshal(buf.Bytes(), &creds); err != nil {
		t.Fatalf("expected valid JSON on stdout, got %q: %v", buf.String(), err)
	}
	if creds.Version != 1 || creds.AccessKeyId != dummy {
		t.Fatalf("unexpected credentials JSON: %+v", creds)
	}

	content, err := os.ReadFile(CredentialsFilePath)
	if err != nil {
		t.Fatalf("reading credentials file: %v", err)
	}
	got := string(content)
	for _, want := range []string{
		"--portal nine",
		"--start-url https://nine.awsapps.com/start",
		"--region ap-southeast-2",
		"--config-path " + configPath,
		"assume -q -a 036646201283 -n read-only -p nine-dev",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("expected credentials file to contain %q, got:\n%s", want, got)
		}
	}
}
