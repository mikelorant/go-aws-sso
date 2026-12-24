package internal

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/awserr"
	"github.com/aws/aws-sdk-go/service/sso"
	"github.com/aws/aws-sdk-go/service/sso/ssoiface"
	"github.com/aws/aws-sdk-go/service/ssooidc"
	. "github.com/theurichde/go-aws-sso/pkg/sso"
)

type fixedTimer struct {
	now time.Time
}

func (f fixedTimer) Now() time.Time {
	return f.now
}

type staticSelector struct {
	index int
	value string
}

func (s staticSelector) Select(string, []string, func(string, int) bool) (int, string) {
	return s.index, s.value
}

func (s staticSelector) Prompt(string, string) string {
	return s.value
}

type recordingSSOClient struct {
	ssoiface.SSOAPI
	roleCredsCalls   []sso.GetRoleCredentialsInput
	listAccountCalls []sso.ListAccountsInput
	roleCredsFunc    func(*sso.GetRoleCredentialsInput) (*sso.GetRoleCredentialsOutput, error)
	listAccountsFunc func(*sso.ListAccountsInput) (*sso.ListAccountsOutput, error)
	listRolesFunc    func(*sso.ListAccountRolesInput) (*sso.ListAccountRolesOutput, error)
}

func (r *recordingSSOClient) GetRoleCredentials(input *sso.GetRoleCredentialsInput) (*sso.GetRoleCredentialsOutput, error) {
	r.roleCredsCalls = append(r.roleCredsCalls, *input)
	return r.roleCredsFunc(input)
}

func (r *recordingSSOClient) ListAccounts(input *sso.ListAccountsInput) (*sso.ListAccountsOutput, error) {
	r.listAccountCalls = append(r.listAccountCalls, *input)
	if r.listAccountsFunc != nil {
		return r.listAccountsFunc(input)
	}
	return &sso.ListAccountsOutput{}, nil
}

func (r *recordingSSOClient) ListAccountRoles(input *sso.ListAccountRolesInput) (*sso.ListAccountRolesOutput, error) {
	if r.listRolesFunc != nil {
		return r.listRolesFunc(input)
	}
	return &sso.ListAccountRolesOutput{}, nil
}

func setupRefreshTestEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("TMPDIR", t.TempDir())

	oldCredsPath := CredentialsFilePath
	CredentialsFilePath = filepath.Join(t.TempDir(), "credentials")
	t.Cleanup(func() { CredentialsFilePath = oldCredsPath })

	oldConfig := Config
	Config = RuntimeConfig{Headless: true}
	t.Cleanup(func() { Config = oldConfig })

	return filepath.Join(t.TempDir(), "config.yml")
}

func writePortalTokenCache(t *testing.T, portal PortalContext, token string) string {
	t.Helper()
	path := PortalCacheFileDestination(portal.StartURL, portal.Region, "access-token")
	WriteStructToFile(ClientInformation{
		StartUrl:             portal.StartURL,
		Region:               portal.Region,
		AccessToken:          token,
		AccessTokenExpiresAt: time.Now().Add(time.Hour),
	}, path)
	return path
}

func newTestOIDCClient(accessToken string) mockSSOOIDCClient {
	dummy := "dummy"
	expires := int64(0)
	expiresIn := int64(3600)
	return mockSSOOIDCClient{
		CreateTokenOutput: ssooidc.CreateTokenOutput{
			AccessToken: &accessToken,
			ExpiresIn:   &expiresIn,
		},
		RegisterClientOutput: ssooidc.RegisterClientOutput{
			ClientId:              &dummy,
			ClientSecret:          &dummy,
			ClientSecretExpiresAt: &expires,
		},
		StartDeviceAuthorizationOutput: ssooidc.StartDeviceAuthorizationOutput{
			DeviceCode:              &dummy,
			UserCode:                &dummy,
			VerificationUri:         &dummy,
			VerificationUriComplete: &dummy,
		},
	}
}

func dummyRoleCredentialsOutput(accessKey string) *sso.GetRoleCredentialsOutput {
	exp := time.Now().Add(time.Hour).UnixMilli()
	return &sso.GetRoleCredentialsOutput{
		RoleCredentials: &sso.RoleCredentials{
			AccessKeyId:     aws.String(accessKey),
			SecretAccessKey: aws.String("secret-" + accessKey),
			SessionToken:    aws.String("token-" + accessKey),
			Expiration:      aws.Int64(exp),
		},
	}
}

func unauthorizedError() error {
	return awserr.NewRequestFailure(
		awserr.New("UnauthorizedException", "token expired", nil),
		401,
		"req-401",
	)
}

func TestRefreshCredentialsForPortal_IsolatesLastUsageBetweenPortals(t *testing.T) {
	configPath := setupRefreshTestEnv(t)
	timer := fixedTimer{now: time.Now()}

	nine := PortalContext{
		Name:     "nine",
		StartURL: "https://nine.awsapps.com/start",
		Region:   "ap-southeast-2",
	}
	streamco := PortalContext{
		Name:     "streamco",
		StartURL: "https://streamco.awsapps.com/start",
		Region:   "us-east-1",
	}

	writePortalTokenCache(t, nine, "nine-token")
	writePortalTokenCache(t, streamco, "streamco-token")

	SaveUsageInformationForPortal(nine, configPath, "111111111111", "nine-dev", "NineReadOnly")
	SaveUsageInformationForPortal(streamco, configPath, "222222222222", "streamco-prod", "StreamcoAdmin")

	nineUsagePath := PortalCacheFileDestination(nine.StartURL, nine.Region, "last-usage")
	streamcoUsagePath := PortalCacheFileDestination(streamco.StartURL, streamco.Region, "last-usage")
	if nineUsagePath == streamcoUsagePath {
		t.Fatalf("expected distinct last-usage cache paths, both were %s", nineUsagePath)
	}

	ssoClient := &recordingSSOClient{
		roleCredsFunc: func(in *sso.GetRoleCredentialsInput) (*sso.GetRoleCredentialsOutput, error) {
			return dummyRoleCredentialsOutput("AKIA-" + aws.StringValue(in.AccountId)), nil
		},
	}
	oidcClient := newTestOIDCClient("unused-token")

	RefreshCredentialsForPortal(oidcClient, ssoClient, timer, nine, "nine-profile", configPath, true, staticSelector{})
	RefreshCredentialsForPortal(oidcClient, ssoClient, timer, streamco, "streamco-profile", configPath, true, staticSelector{})
	RefreshCredentialsForPortal(oidcClient, ssoClient, timer, nine, "nine-profile", configPath, true, staticSelector{})

	if len(ssoClient.roleCredsCalls) != 3 {
		t.Fatalf("expected 3 GetRoleCredentials calls, got %d", len(ssoClient.roleCredsCalls))
	}

	want := []struct {
		accountID string
		roleName  string
		token     string
	}{
		{"111111111111", "NineReadOnly", "nine-token"},
		{"222222222222", "StreamcoAdmin", "streamco-token"},
		{"111111111111", "NineReadOnly", "nine-token"},
	}
	for i, w := range want {
		got := ssoClient.roleCredsCalls[i]
		if aws.StringValue(got.AccountId) != w.accountID ||
			aws.StringValue(got.RoleName) != w.roleName ||
			aws.StringValue(got.AccessToken) != w.token {
			t.Errorf("call %d: got (%s, %s, %s), want (%s, %s, %s)",
				i,
				aws.StringValue(got.AccountId),
				aws.StringValue(got.RoleName),
				aws.StringValue(got.AccessToken),
				w.accountID, w.roleName, w.token,
			)
		}
	}

	credsBytes, err := os.ReadFile(CredentialsFilePath)
	if err != nil {
		t.Fatalf("reading credentials file: %v", err)
	}
	creds := string(credsBytes)
	for _, substr := range []string{"[nine-profile]", "AKIA-111111111111", "ap-southeast-2", "[streamco-profile]", "AKIA-222222222222", "us-east-1"} {
		if !strings.Contains(creds, substr) {
			t.Errorf("expected credentials file to contain %q, got:\n%s", substr, creds)
		}
	}
}

func TestRefreshCredentialsForPortal_LegacyLastUsageFallback(t *testing.T) {
	t.Run("reuses true legacy last-usage when matching legacy access-token exists", func(t *testing.T) {
		configPath := setupRefreshTestEnv(t)
		timer := fixedTimer{now: time.Now()}

		nine := PortalContext{
			Name:     "nine",
			StartURL: "https://nine.awsapps.com/start",
			Region:   "ap-southeast-2",
		}

		writePortalTokenCache(t, nine, "nine-token")
		legacyTokenPath := ClientInfoFileDestination(nine.StartURL, configPath, "access-token")
		WriteStructToFile(ClientInformation{
			StartUrl:             nine.StartURL,
			Region:               nine.Region,
			AccessToken:          "legacy-nine-token",
			AccessTokenExpiresAt: timer.Now().Add(-time.Hour), // expired still confirms same identity
		}, legacyTokenPath)

		primaryUsagePath := PortalCacheFileDestination(nine.StartURL, nine.Region, "last-usage")
		if _, err := os.Stat(primaryUsagePath); !os.IsNotExist(err) {
			t.Fatalf("expected portal-scoped last-usage %s not to exist yet, err=%v", primaryUsagePath, err)
		}

		legacyUsagePath := ClientInfoFileDestination(nine.StartURL, configPath, "last-usage")
		WriteStructToFile(LastUsageInformation{
			AccountId:   "333333333333",
			AccountName: "legacy-account",
			Role:        "LegacyRole",
		}, legacyUsagePath)

		ssoClient := &recordingSSOClient{
			roleCredsFunc: func(in *sso.GetRoleCredentialsInput) (*sso.GetRoleCredentialsOutput, error) {
				return dummyRoleCredentialsOutput("AKIA-LEGACY"), nil
			},
		}

		RefreshCredentialsForPortal(newTestOIDCClient("unused-token"), ssoClient, timer, nine, "legacy-profile", configPath, true, staticSelector{})

		if len(ssoClient.listAccountCalls) != 0 {
			t.Errorf("expected no ListAccounts call when legacy last-usage matches, got %d", len(ssoClient.listAccountCalls))
		}
		if len(ssoClient.roleCredsCalls) != 1 {
			t.Fatalf("expected 1 GetRoleCredentials call, got %d", len(ssoClient.roleCredsCalls))
		}
		got := ssoClient.roleCredsCalls[0]
		if aws.StringValue(got.AccountId) != "333333333333" || aws.StringValue(got.RoleName) != "LegacyRole" {
			t.Errorf("expected legacy account/role (333333333333, LegacyRole), got (%s, %s)",
				aws.StringValue(got.AccountId), aws.StringValue(got.RoleName))
		}
	})

	t.Run("reuses legacy last-usage with matching recorded identity", func(t *testing.T) {
		configPath := setupRefreshTestEnv(t)
		nine := PortalContext{
			Name:     "nine",
			StartURL: "https://nine.awsapps.com/start",
			Region:   "ap-southeast-2",
		}
		legacyUsagePath := ClientInfoFileDestination(nine.StartURL, configPath, "last-usage")
		WriteStructToFile(LastUsageInformation{
			AccountId:   "444444444444",
			AccountName: "tagged-legacy",
			Role:        "TaggedRole",
			StartURL:    nine.StartURL,
			Region:      nine.Region,
		}, legacyUsagePath)

		lui, err := readUsageInformationForPortal(nine, configPath)
		if err != nil {
			t.Fatalf("expected matching legacy last-usage to load, got error: %v", err)
		}
		if lui.AccountId != "444444444444" || lui.Role != "TaggedRole" {
			t.Fatalf("unexpected last-usage: %+v", lui)
		}
	})

	t.Run("rejects legacy last-usage when identity mismatches or legacy token missing", func(t *testing.T) {
		cases := []struct {
			name        string
			legacyUsage LastUsageInformation
			writeToken  func(path string)
		}{
			{
				name: "mismatched start_url",
				legacyUsage: LastUsageInformation{
					AccountId: "999999999999", Role: "OtherRole",
					StartURL: "https://other.awsapps.com/start", Region: "ap-southeast-2",
				},
			},
			{
				name: "mismatched region",
				legacyUsage: LastUsageInformation{
					AccountId: "999999999999", Role: "OtherRole",
					StartURL: "https://nine.awsapps.com/start", Region: "us-east-1",
				},
			},
			{
				name:        "untagged legacy without legacy access-token",
				legacyUsage: LastUsageInformation{AccountId: "999999999999", Role: "OtherRole"},
			},
			{
				name:        "untagged legacy with mismatched legacy access-token",
				legacyUsage: LastUsageInformation{AccountId: "999999999999", Role: "OtherRole"},
				writeToken: func(path string) {
					WriteStructToFile(ClientInformation{
						StartUrl: "https://other.awsapps.com/start",
						Region:   "ap-southeast-2",
					}, path)
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				configPath := setupRefreshTestEnv(t)
				nine := PortalContext{
					Name:     "nine",
					StartURL: "https://nine.awsapps.com/start",
					Region:   "ap-southeast-2",
				}
				WriteStructToFile(tc.legacyUsage, ClientInfoFileDestination(nine.StartURL, configPath, "last-usage"))
				if tc.writeToken != nil {
					tc.writeToken(ClientInfoFileDestination(nine.StartURL, configPath, "access-token"))
				}
				if lui, err := readUsageInformationForPortal(nine, configPath); err == nil {
					t.Fatalf("expected legacy last-usage to be rejected, got %+v", lui)
				} else if !os.IsNotExist(err) {
					t.Fatalf("expected os.ErrNotExist, got %v", err)
				}
			})
		}
	})
}

type panicPrompt struct {
	called bool
}

func (p *panicPrompt) Select(string, []string, func(string, int) bool) (int, string) {
	p.called = true
	panic("prompter.Select must not be called in non-interactive mode")
}

func (p *panicPrompt) Prompt(string, string) string {
	p.called = true
	panic("prompter.Prompt must not be called in non-interactive mode")
}

func TestRefreshCredentialsForPortalWithOptions_NonInteractiveMissingLastUsage(t *testing.T) {
	configPath := setupRefreshTestEnv(t)
	timer := fixedTimer{now: time.Now()}
	portal := PortalContext{
		Name:     "nine",
		StartURL: "https://nine.awsapps.com/start",
		Region:   "ap-southeast-2",
	}
	writePortalTokenCache(t, portal, "nine-token")

	prompter := &panicPrompt{}
	err := RefreshCredentialsForPortalWithOptions(
		newTestOIDCClient("unused-token"),
		&recordingSSOClient{},
		timer,
		portal,
		"nine-profile",
		configPath,
		true,
		false,
		prompter,
	)
	if err == nil {
		t.Fatal("expected error when last-usage is missing in non-interactive mode")
	}
	if prompter.called {
		t.Fatal("expected prompter not to be called in non-interactive mode")
	}
	if !strings.Contains(err.Error(), "assume") || !strings.Contains(err.Error(), "refresh") {
		t.Errorf("expected actionable error message mentioning refresh and assume, got: %v", err)
	}
}

func TestRefreshCredentialsForPortal_GetRoleCredentials401RemovesOnlyResolvedPortalCache(t *testing.T) {
	configPath := setupRefreshTestEnv(t)
	timer := fixedTimer{now: time.Now()}

	nine := PortalContext{
		Name:     "nine",
		StartURL: "https://nine.awsapps.com/start",
		Region:   "ap-southeast-2",
	}
	streamco := PortalContext{
		Name:     "streamco",
		StartURL: "https://streamco.awsapps.com/start",
		Region:   "us-east-1",
	}

	nineCachePath := writePortalTokenCache(t, nine, "stale-nine-token")
	streamcoCachePath := writePortalTokenCache(t, streamco, "valid-streamco-token")

	streamcoBefore, err := os.ReadFile(streamcoCachePath)
	if err != nil {
		t.Fatalf("reading streamco cache before refresh: %v", err)
	}

	SaveUsageInformationForPortal(nine, configPath, "111111111111", "nine-dev", "NineReadOnly")
	SaveUsageInformationForPortal(streamco, configPath, "222222222222", "streamco-prod", "StreamcoAdmin")

	ssoClient := &recordingSSOClient{
		roleCredsFunc: func(in *sso.GetRoleCredentialsInput) (*sso.GetRoleCredentialsOutput, error) {
			if aws.StringValue(in.AccessToken) == "stale-nine-token" {
				return nil, unauthorizedError()
			}
			return dummyRoleCredentialsOutput("AKIA-RENEWED"), nil
		},
	}

	RefreshCredentialsForPortal(newTestOIDCClient("renewed-nine-token"), ssoClient, timer, nine, "nine-profile", configPath, true, staticSelector{})

	if len(ssoClient.roleCredsCalls) != 2 {
		t.Fatalf("expected 2 GetRoleCredentials calls (initial 401 + retry), got %d", len(ssoClient.roleCredsCalls))
	}
	if aws.StringValue(ssoClient.roleCredsCalls[0].AccessToken) != "stale-nine-token" {
		t.Errorf("first call token = %q, want %q", aws.StringValue(ssoClient.roleCredsCalls[0].AccessToken), "stale-nine-token")
	}
	if aws.StringValue(ssoClient.roleCredsCalls[1].AccessToken) != "renewed-nine-token" {
		t.Errorf("second call token = %q, want %q", aws.StringValue(ssoClient.roleCredsCalls[1].AccessToken), "renewed-nine-token")
	}

	nineAfter, err := ReadClientInformation(nineCachePath)
	if err != nil {
		t.Fatalf("reading renewed nine cache: %v", err)
	}
	if nineAfter.AccessToken != "renewed-nine-token" {
		t.Errorf("expected nine cache token to be renewed-nine-token, got %q", nineAfter.AccessToken)
	}

	streamcoAfter, err := os.ReadFile(streamcoCachePath)
	if err != nil {
		t.Fatalf("reading streamco cache after refresh: %v", err)
	}
	if !bytes.Equal(streamcoBefore, streamcoAfter) {
		t.Errorf("expected streamco cache to remain untouched\nbefore: %s\nafter:  %s", streamcoBefore, streamcoAfter)
	}
}

func TestRefreshCredentialsForPortal_ListAccounts401RemovesOnlyResolvedPortalCache(t *testing.T) {
	configPath := setupRefreshTestEnv(t)
	timer := fixedTimer{now: time.Now()}

	nine := PortalContext{
		Name:     "nine",
		StartURL: "https://nine.awsapps.com/start",
		Region:   "ap-southeast-2",
	}
	streamco := PortalContext{
		Name:     "streamco",
		StartURL: "https://streamco.awsapps.com/start",
		Region:   "us-east-1",
	}

	nineCachePath := writePortalTokenCache(t, nine, "stale-nine-token")
	streamcoCachePath := writePortalTokenCache(t, streamco, "valid-streamco-token")

	streamcoBefore, err := os.ReadFile(streamcoCachePath)
	if err != nil {
		t.Fatalf("reading streamco cache before refresh: %v", err)
	}

	ssoClient := &recordingSSOClient{
		listAccountsFunc: func(in *sso.ListAccountsInput) (*sso.ListAccountsOutput, error) {
			if aws.StringValue(in.AccessToken) == "stale-nine-token" {
				return nil, unauthorizedError()
			}
			return &sso.ListAccountsOutput{
				AccountList: []*sso.AccountInfo{
					{
						AccountId:   aws.String("111111111111"),
						AccountName: aws.String("nine-dev"),
					},
				},
			}, nil
		},
		listRolesFunc: func(in *sso.ListAccountRolesInput) (*sso.ListAccountRolesOutput, error) {
			return &sso.ListAccountRolesOutput{
				RoleList: []*sso.RoleInfo{
					{RoleName: aws.String("NineReadOnly")},
				},
			}, nil
		},
		roleCredsFunc: func(in *sso.GetRoleCredentialsInput) (*sso.GetRoleCredentialsOutput, error) {
			return dummyRoleCredentialsOutput("AKIA-RENEWED"), nil
		},
	}

	RefreshCredentialsForPortal(newTestOIDCClient("renewed-nine-token"), ssoClient, timer, nine, "nine-profile", configPath, true, staticSelector{index: 0})

	if len(ssoClient.listAccountCalls) != 2 {
		t.Fatalf("expected 2 ListAccounts calls (initial 401 + retry), got %d", len(ssoClient.listAccountCalls))
	}
	if aws.StringValue(ssoClient.listAccountCalls[0].AccessToken) != "stale-nine-token" {
		t.Errorf("first ListAccounts token = %q, want %q", aws.StringValue(ssoClient.listAccountCalls[0].AccessToken), "stale-nine-token")
	}
	if aws.StringValue(ssoClient.listAccountCalls[1].AccessToken) != "renewed-nine-token" {
		t.Errorf("second ListAccounts token = %q, want %q", aws.StringValue(ssoClient.listAccountCalls[1].AccessToken), "renewed-nine-token")
	}

	nineAfter, err := ReadClientInformation(nineCachePath)
	if err != nil {
		t.Fatalf("reading renewed nine cache: %v", err)
	}
	if nineAfter.AccessToken != "renewed-nine-token" {
		t.Errorf("expected nine cache token to be renewed-nine-token, got %q", nineAfter.AccessToken)
	}

	streamcoAfter, err := os.ReadFile(streamcoCachePath)
	if err != nil {
		t.Fatalf("reading streamco cache after refresh: %v", err)
	}
	if !bytes.Equal(streamcoBefore, streamcoAfter) {
		t.Errorf("expected streamco cache to remain untouched\nbefore: %s\nafter:  %s", streamcoBefore, streamcoAfter)
	}

	streamcoUsagePath := PortalCacheFileDestination(streamco.StartURL, streamco.Region, "last-usage")
	if _, err := os.Stat(streamcoUsagePath); !os.IsNotExist(err) {
		t.Errorf("expected streamco last-usage %s not to be created, err=%v", streamcoUsagePath, err)
	}

	nineUsage, err := readUsageInformationForPortal(nine, configPath)
	if err != nil {
		t.Fatalf("reading nine last-usage: %v", err)
	}
	if nineUsage.AccountId != "111111111111" || nineUsage.Role != "NineReadOnly" {
		t.Errorf("unexpected nine last-usage: %+v", nineUsage)
	}
}
