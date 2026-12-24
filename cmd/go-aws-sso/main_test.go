package main

import (
	"bytes"
	"errors"
	"flag"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/awserr"
	"github.com/aws/aws-sdk-go/service/sso"
	"github.com/aws/aws-sdk-go/service/sso/ssoiface"
	"github.com/aws/aws-sdk-go/service/ssooidc"
	"github.com/aws/aws-sdk-go/service/ssooidc/ssooidciface"
	. "github.com/theurichde/go-aws-sso/internal"
	. "github.com/theurichde/go-aws-sso/pkg/sso"
	"github.com/urfave/cli/v2"
	"github.com/urfave/cli/v2/altsrc"
)

func TestConfigPath(t *testing.T) {
	tests := []struct {
		name  string
		flags []string
		want  AppConfig
	}{
		{
			name: "settings from YAML",
			want: AppConfig{StartUrl: "https://portal.awsapps.com/start", Region: "eu-central-1"},
		},
		{
			name:  "CLI flags override YAML",
			flags: []string{"--start-url", "https://override.awsapps.com/start", "--region", "us-east-1"},
			want:  AppConfig{StartUrl: "https://override.awsapps.com/start", Region: "us-east-1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "portal.yaml")
			err := os.WriteFile(configPath, []byte("start-url: https://portal.awsapps.com/start\nregion: eu-central-1\n"), 0600)
			if err != nil {
				t.Fatal(err)
			}
			called := false
			action := func(context *cli.Context) error {
				called = true
				checkMandatoryFlags(context)
				if got := context.String("start-url"); got != tt.want.StartUrl {
					t.Errorf("start-url = %q, want %q", got, tt.want.StartUrl)
				}
				if got := context.String("region"); got != tt.want.Region {
					t.Errorf("region = %q, want %q", got, tt.want.Region)
				}
				return nil
			}
			flags := []cli.Flag{
				&cli.StringFlag{Name: "config-path"},
				altsrc.NewStringFlag(&cli.StringFlag{Name: "start-url"}),
				altsrc.NewStringFlag(&cli.StringFlag{Name: "region"}),
			}
			app := &cli.App{
				Flags:  flags,
				Before: readConfigFile(flags),
				Action: action,
			}
			args := []string{"go-aws-sso", "--config-path", configPath}
			args = append(args, tt.flags...)
			if err := app.Run(args); err != nil {
				t.Fatal(err)
			}
			if !called {
				t.Fatal("login action was not called")
			}
		})
	}
}

func TestMissingConfigPath(t *testing.T) {
	tests := []struct {
		name    string
		command string
		want    AppConfig
	}{
		{
			name: "root creates missing config",
			want: AppConfig{StartUrl: "https://portal.awsapps.com/start", Region: "eu-central-1"},
		},
		{
			name:    "assume creates missing config",
			command: "assume",
			want:    AppConfig{StartUrl: "https://portal.awsapps.com/start", Region: "eu-central-1"},
		},
		{
			name:    "refresh creates missing config",
			command: "refresh",
			want:    AppConfig{StartUrl: "https://portal.awsapps.com/start", Region: "eu-central-1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "nested", "portal.yaml")
			action := func(context *cli.Context) error {
				if _, err := os.Stat(configPath); !os.IsNotExist(err) {
					t.Fatalf("loading should not create a config, got %v", err)
				}
				if err := ensureConfigFile(context); err != nil {
					return err
				}
				config := ReadConfig(configPath)
				if config.StartUrl != context.String("start-url") || config.Region != context.String("region") {
					t.Fatalf("generated config differs from parsed settings: %+v", config)
				}
				return nil
			}
			configPathFlag := &cli.StringFlag{Name: "config-path"}
			flags := []cli.Flag{
				altsrc.NewStringFlag(&cli.StringFlag{Name: "start-url"}),
				altsrc.NewStringFlag(&cli.StringFlag{Name: "region"}),
			}
			app := &cli.App{
				Flags:  []cli.Flag{configPathFlag},
				Action: action,
			}
			args := []string{"go-aws-sso", "--config-path", configPath}
			if tt.command != "" {
				app.Before = readConfigFile(nil)
				app.Commands = []*cli.Command{{
					Name:   tt.command,
					Flags:  flags,
					Before: readConfigFile(flags),
					Action: action,
				}}
				args = append(args, tt.command)
			} else {
				app.Flags = append(app.Flags, flags...)
				app.Before = readConfigFile(flags)
			}
			settings := []string{"--start-url", tt.want.StartUrl, "--region", tt.want.Region}
			args = append(args, settings...)
			if err := app.Run(args); err != nil {
				t.Fatal(err)
			}
			config := ReadConfig(configPath)
			if !reflect.DeepEqual(*config, tt.want) {
				t.Errorf("got: %+v, want: %+v", *config, tt.want)
			}
		})
	}
}

func TestMandatoryFlagsDoNotCreateConfig(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "portal.yaml")
	flags := flag.NewFlagSet("test", flag.ContinueOnError)
	flags.String("config-path", configPath, "")
	flags.String("start-url", "https://portal.awsapps.com/start", "")
	flags.String("region", "eu-central-1", "")
	checkMandatoryFlags(cli.NewContext(nil, flags, nil))
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("mandatory flag check should not create a config, got %v", err)
	}
}

func TestInvalidConfigPath(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "portal.yaml")
	if err := os.WriteFile(configPath, []byte("region: ["), 0600); err != nil {
		t.Fatal(err)
	}
	flags := []cli.Flag{
		&cli.StringFlag{Name: "config-path"},
		altsrc.NewStringFlag(&cli.StringFlag{Name: "start-url"}),
		altsrc.NewStringFlag(&cli.StringFlag{Name: "region"}),
	}
	app := &cli.App{
		Flags:  flags,
		Before: readConfigFile(flags),
		Action: func(*cli.Context) error {
			t.Fatal("invalid config must not reach login")
			return nil
		},
	}
	if err := app.Run([]string{"go-aws-sso", "--config-path", configPath}); err == nil {
		t.Fatal("expected invalid YAML error")
	}
}

func TestForceRemovesOnlySelectedPortalToken(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("TMPDIR", t.TempDir())
	configPath := filepath.Join(t.TempDir(), "portal.yaml")
	const region = "eu-central-1"
	for _, portal := range []string{"portal-a", "portal-b"} {
		WriteStructToFile(ClientInformation{StartUrl: portal, Region: region}, PortalCacheFileDestination(portal, region, "access-token"))
		WriteStructToFile(ClientInformation{StartUrl: portal}, ClientInfoFileDestination(portal, configPath, ""))
	}
	matchingLegacyPath := ClientInfoFileDestination("portal-b", "", "")
	WriteStructToFile(ClientInformation{StartUrl: "portal-b"}, matchingLegacyPath)
	lockPath := filepath.Join(os.TempDir(), "go-aws-sso-"+PortalCacheKey("portal-b", region)+".lock")
	if err := os.WriteFile(lockPath, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	otherLockPath := filepath.Join(os.TempDir(), "go-aws-sso-"+PortalCacheKey("portal-a", region)+".lock")
	if err := os.WriteFile(otherLockPath, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}

	flags := flag.NewFlagSet("force", flag.ContinueOnError)
	flags.Bool("force", true, "")
	flags.String("start-url", "portal-b", "")
	flags.String("region", region, "")
	flags.String("config-path", configPath, "")
	applyForceFlag(cli.NewContext(cli.NewApp(), flags, nil))

	if _, err := os.Stat(PortalCacheFileDestination("portal-b", region, "access-token")); !os.IsNotExist(err) {
		t.Fatalf("portal B isolated token was not removed: %v", err)
	}
	if _, err := os.Stat(ClientInfoFileDestination("portal-b", configPath, "")); !os.IsNotExist(err) {
		t.Fatalf("portal B legacy token was not removed: %v", err)
	}
	if _, err := os.Stat(matchingLegacyPath); !os.IsNotExist(err) {
		t.Fatalf("portal B matching default legacy token was not removed: %v", err)
	}
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("portal B lock file was not removed: %v", err)
	}
	if _, err := ReadClientInformation(PortalCacheFileDestination("portal-a", region, "access-token")); err != nil {
		t.Fatalf("forcing portal B removed portal A isolated token: %v", err)
	}
	if _, err := ReadClientInformation(ClientInfoFileDestination("portal-a", configPath, "")); err != nil {
		t.Fatalf("forcing portal B removed portal A legacy token: %v", err)
	}
	if _, err := os.Stat(otherLockPath); err != nil {
		t.Fatalf("forcing portal B removed portal A lock file: %v", err)
	}
}

func TestRefreshUsesSelectedPortal(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	configPath := filepath.Join(t.TempDir(), "portal.yaml")
	previousPath, previousConfig := CredentialsFilePath, Config
	CredentialsFilePath = filepath.Join(t.TempDir(), "credentials")
	defer func() { CredentialsFilePath, Config = previousPath, previousConfig }()
	for _, portal := range []string{"b", "a"} {
		startUrl := "https://" + portal + ".awsapps.com/start"
		SaveUsageInformation(
			&sso.AccountInfo{AccountId: aws.String("account-" + portal), AccountName: aws.String(portal)},
			&sso.RoleInfo{RoleName: aws.String("role-" + portal)}, startUrl, configPath,
		)
		WriteStructToFile(ClientInformation{
			StartUrl: startUrl, AccessToken: "token-" + portal,
			AccessTokenExpiresAt: time.Now().Add(time.Hour),
		}, filepath.Join(home, ".aws", "sso", "cache", "access-token-"+portal+".awsapps.com.json"))
	}
	request := &sso.GetRoleCredentialsInput{}
	client := mockSSOClient{
		ReceivedInput: request,
		GetRoleCredentialsOutput: sso.GetRoleCredentialsOutput{RoleCredentials: &sso.RoleCredentials{
			AccessKeyId: aws.String("refreshed-key"), SecretAccessKey: aws.String("refreshed-secret"),
			SessionToken: aws.String("refreshed-session"), Expiration: aws.Int64(time.Now().Add(time.Hour).UnixMilli()),
		}},
	}
	flags := flag.NewFlagSet("refresh", flag.ContinueOnError)
	flags.String("start-url", "https://b.awsapps.com/start", "")
	flags.String("config-path", configPath, "")
	flags.String("profile", "portal-b", "")
	flags.String("region", "eu-central-1", "")
	RefreshCredentials(nil, client, cli.NewContext(nil, flags, nil))
	if aws.StringValue(request.AccountId) != "account-b" || aws.StringValue(request.RoleName) != "role-b" || aws.StringValue(request.AccessToken) != "token-b" {
		t.Fatal("refresh did not request the selected portal's account, role and token")
	}
}

func TestRefreshUsesLegacyCacheWithoutConfigPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	previousPath, previousConfig := CredentialsFilePath, Config
	CredentialsFilePath = filepath.Join(t.TempDir(), "credentials")
	defer func() { CredentialsFilePath, Config = previousPath, previousConfig }()
	startUrl := "https://b.awsapps.com/start"
	WriteStructToFile(ClientInformation{
		StartUrl: startUrl, AccessToken: "token-legacy",
		AccessTokenExpiresAt: time.Now().Add(time.Hour),
	}, filepath.Join(home, ".aws", "sso", "cache", "access-token.json"))
	WriteStructToFile(LastUsageInformation{
		AccountId: "account-legacy", AccountName: "legacy", Role: "role-legacy",
	}, filepath.Join(home, ".aws", "sso", "cache", "last-usage.json"))
	request := &sso.GetRoleCredentialsInput{}
	client := mockSSOClient{
		ReceivedInput: request,
		GetRoleCredentialsOutput: sso.GetRoleCredentialsOutput{RoleCredentials: &sso.RoleCredentials{
			AccessKeyId: aws.String("refreshed-key"), SecretAccessKey: aws.String("refreshed-secret"),
			SessionToken: aws.String("refreshed-session"), Expiration: aws.Int64(time.Now().Add(time.Hour).UnixMilli()),
		}},
	}
	flags := flag.NewFlagSet("refresh", flag.ContinueOnError)
	flags.String("start-url", startUrl, "")
	flags.String("profile", "default", "")
	flags.String("region", "eu-central-1", "")
	RefreshCredentials(nil, client, cli.NewContext(nil, flags, nil))
	if aws.StringValue(request.AccountId) != "account-legacy" || aws.StringValue(request.RoleName) != "role-legacy" || aws.StringValue(request.AccessToken) != "token-legacy" {
		t.Fatal("refresh did not read the original cache files")
	}
}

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
	ReceivedInput *sso.GetRoleCredentialsInput
	ErrOnce       error
	Calls         *int
	ssoiface.SSOAPI
	GetRoleCredentialsOutput sso.GetRoleCredentialsOutput
	ListAccountRolesOutput   sso.ListAccountRolesOutput
	ListAccountsOutput       sso.ListAccountsOutput
}

func (m mockSSOClient) ListAccountRoles(_ *sso.ListAccountRolesInput) (*sso.ListAccountRolesOutput, error) {
	return &m.ListAccountRolesOutput, nil
}

func (m mockSSOClient) ListAccounts(_ *sso.ListAccountsInput) (*sso.ListAccountsOutput, error) {
	return &m.ListAccountsOutput, nil
}

func (m mockSSOClient) GetRoleCredentials(input *sso.GetRoleCredentialsInput) (*sso.GetRoleCredentialsOutput, error) {
	if m.Calls != nil {
		*m.Calls++
	}
	if m.ReceivedInput != nil {
		*m.ReceivedInput = *input
	}
	if m.ErrOnce != nil && m.Calls != nil && *m.Calls == 1 {
		return nil, m.ErrOnce
	}
	return &m.GetRoleCredentialsOutput, nil
}

type mockTime struct {
	Timer
}

func (t mockTime) Now() time.Time {
	return time.Date(2021, 01, 01, 00, 00, 00, 00, &time.Location{})
}

func Test_start(t *testing.T) {
	os.Remove(os.TempDir() + "/go-aws-sso.lock")
	temp, err := os.CreateTemp("", "go-aws-sso_start")
	check(err)
	CredentialsFilePath = temp.Name()
	defer func(path string) {
		os.RemoveAll(path)
		os.Remove(os.TempDir() + "/go-aws-sso.lock")
	}(CredentialsFilePath)

	dummyInt := int64(132465)
	dummy := "dummy"
	accessToken := "AccessToken"
	accountId := "AccountId"
	accountName := "AccountName"
	roleName := "RoleName"
	accountId2 := "AccountId_2"
	accountName2 := "AccountName_2"
	roleName2 := "RoleName_2"

	ssoClient := mockSSOClient{
		SSOAPI: nil,
		GetRoleCredentialsOutput: sso.GetRoleCredentialsOutput{RoleCredentials: &sso.RoleCredentials{
			AccessKeyId:     &dummy,
			Expiration:      &dummyInt,
			SecretAccessKey: &dummy,
			SessionToken:    &dummy,
		}},
		ListAccountRolesOutput: sso.ListAccountRolesOutput{
			RoleList: []*sso.RoleInfo{
				{
					AccountId: &accountId,
					RoleName:  &roleName,
				},
				{
					AccountId: &accountId2,
					RoleName:  &roleName2,
				},
			},
		},
		ListAccountsOutput: sso.ListAccountsOutput{
			AccountList: []*sso.AccountInfo{
				{
					AccountId:   &accountId,
					AccountName: &accountName,
				},
				{
					AccountId:   &accountId2,
					AccountName: &accountName2,
				},
			},
		},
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

	_ = os.Setenv("HOME", "/tmp")

	flagSet := flag.NewFlagSet("start", 0)
	flagSet.String("start-url", "readConfigFile", "")
	flagSet.String("profile", "default", "")
	flagSet.String("region", "eu-central-1", "")
	flagSet.Bool("persist", true, "")

	newContext := cli.NewContext(nil, flagSet, nil)

	selector := &mockPromptUISelector{}

	start(oidcClient, ssoClient, newContext, selector)

	content, _ := os.ReadFile(CredentialsFilePath)
	got := string(content)
	want := "[default]\naws_access_key_id     = dummy\naws_secret_access_key = dummy\naws_session_token     = dummy\nregion                = eu-central-1\n"

	if got != want {
		t.Errorf("Got: %v, but wanted: %v", got, want)
	}
}

type mockPromptUISelector struct {
	selectIndex int
	promptValue string
	selectCalls int
}

func (receiver *mockPromptUISelector) Select(_ string, _ []string, _ func(input string, index int) bool) (int, string) {
	receiver.selectCalls++
	return receiver.selectIndex, ""
}

func (receiver *mockPromptUISelector) Prompt(_ string, _ string) string {
	return receiver.promptValue
}

func Test_initializeLogger(t *testing.T) {
	type levelsEnabled struct {
		fatal bool
		error bool
		warn  bool
		info  bool
		debug bool
	}
	tests := []struct {
		name  string
		flags []string
		want  levelsEnabled
	}{
		{
			name:  "default",
			flags: []string{},
			want: levelsEnabled{
				fatal: true,
				error: true,
				warn:  true,
				info:  true,
				debug: false,
			},
		},
		{
			name:  "debug flag only",
			flags: []string{"--debug"},
			want: levelsEnabled{
				fatal: true,
				error: true,
				warn:  true,
				info:  true,
				debug: true,
			},
		},
		{
			name:  "quiet flag only",
			flags: []string{"--quiet"},
			want: levelsEnabled{
				fatal: true,
				error: true,
				warn:  false,
				info:  false,
				debug: false,
			},
		},
		{
			name:  "quiet flag alias only",
			flags: []string{"-q"},
			want: levelsEnabled{
				fatal: true,
				error: true,
				warn:  false,
				info:  false,
				debug: false,
			},
		},
		{
			name:  "quiet flag alternate alias only",
			flags: []string{"--non-interactive"},
			want: levelsEnabled{
				fatal: true,
				error: true,
				warn:  false,
				info:  false,
				debug: false,
			},
		},
		{
			name:  "quiet flag overrides debug flag",
			flags: []string{"--debug", "--quiet"},
			want: levelsEnabled{
				fatal: true,
				error: true,
				warn:  false,
				info:  false,
				debug: false,
			},
		},
	}
	// replace the zap logger with a temporary instance
	emptyLogger := &zap.Logger{}
	reset := zap.ReplaceGlobals(emptyLogger)
	defer reset()
	for _, tt := range tests {
		zap.ReplaceGlobals(emptyLogger)
		t.Run(tt.name, func(t *testing.T) {
			flagSet := flag.NewFlagSet("test-set", flag.ContinueOnError)
			flagSet.Bool("debug", false, "")
			flagPtr := flagSet.Bool("quiet", false, "")
			flagSet.BoolVar(flagPtr, "q", false, "")
			flagSet.BoolVar(flagPtr, "non-interactive", false, "")

			err := flagSet.Parse(tt.flags)
			if err != nil {
				t.Fatal(err)
			}
			context := cli.NewContext(nil, flagSet, nil)

			initializeLogger(context)
			initializedLogger := zap.L()
			if initializedLogger == emptyLogger {
				t.Errorf("initializeLogger() did not initialize the logger")
			}
			// check if the logger is enabled for the desired levels
			gotLevels := levelsEnabled{
				fatal: initializedLogger.Core().Enabled(zapcore.FatalLevel),
				error: initializedLogger.Core().Enabled(zapcore.ErrorLevel),
				warn:  initializedLogger.Core().Enabled(zapcore.WarnLevel),
				info:  initializedLogger.Core().Enabled(zapcore.InfoLevel),
				debug: initializedLogger.Core().Enabled(zapcore.DebugLevel),
			}
			if tt.want != gotLevels {
				t.Errorf("Got: %v, but wanted: %v", gotLevels, tt.want)
			}
		})
	}

	t.Run("quiet routes errors to stderr and suppresses stdout", func(t *testing.T) {
		origStdout, origStderr := os.Stdout, os.Stderr
		rOut, wOut, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		rErr, wErr, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout, os.Stderr = wOut, wErr
		t.Cleanup(func() {
			os.Stdout, os.Stderr = origStdout, origStderr
		})

		flagSet := flag.NewFlagSet("test-quiet-output", flag.ContinueOnError)
		flagSet.Bool("debug", false, "")
		flagSet.Bool("quiet", true, "")
		initializeLogger(cli.NewContext(nil, flagSet, nil))

		zap.S().Debug("quiet-debug")
		zap.S().Info("quiet-info")
		zap.S().Warn("quiet-warn")
		zap.S().Error("quiet-error")
		_ = zap.L().Sync()

		_ = wOut.Close()
		_ = wErr.Close()
		os.Stdout, os.Stderr = origStdout, origStderr

		var outBuf, errBuf bytes.Buffer
		_, _ = outBuf.ReadFrom(rOut)
		_, _ = errBuf.ReadFrom(rErr)
		_ = rOut.Close()
		_ = rErr.Close()

		if outBuf.Len() != 0 {
			t.Errorf("expected empty stdout in quiet mode, got %q", outBuf.String())
		}
		errStr := errBuf.String()
		for _, suppressed := range []string{"quiet-debug", "quiet-info", "quiet-warn"} {
			if strings.Contains(errStr, suppressed) {
				t.Errorf("expected %q to be suppressed on stderr, got %q", suppressed, errStr)
			}
		}
		if !strings.Contains(errStr, "quiet-error") {
			t.Errorf("expected error log on stderr in quiet mode, got %q", errStr)
		}
	})
}

func TestPortalFlagBeforeAndAfterSubcommands(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.yml")
	cfg := AppConfig{
		Region:        "ap-southeast-2",
		DefaultPortal: "nine",
		Portals: map[string]PortalConfig{
			"nine":          {StartURL: "https://nine.awsapps.com/start"},
			"streamco":      {StartURL: "https://streamco.awsapps.com/start"},
			"international": {StartURL: "https://international.awsapps.com/start", Region: "eu-west-1"},
		},
	}
	if err := WriteAppConfig(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := WriteActivePortal(configPath, "nine"); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		args       []string
		wantName   string
		wantURL    string
		wantRegion string
	}{
		{
			name:       "portal before assume",
			args:       []string{"go-aws-sso", "--config-path", configPath, "--portal", "streamco", "assume", "-a", "123", "-n", "role"},
			wantName:   "streamco",
			wantURL:    "https://streamco.awsapps.com/start",
			wantRegion: "ap-southeast-2",
		},
		{
			name:       "portal after assume",
			args:       []string{"go-aws-sso", "--config-path", configPath, "assume", "--portal", "international", "-a", "123", "-n", "role"},
			wantName:   "international",
			wantURL:    "https://international.awsapps.com/start",
			wantRegion: "eu-west-1",
		},
		{
			name:       "portal before refresh",
			args:       []string{"go-aws-sso", "--config-path", configPath, "--portal", "international", "refresh"},
			wantName:   "international",
			wantURL:    "https://international.awsapps.com/start",
			wantRegion: "eu-west-1",
		},
		{
			name:       "portal after refresh",
			args:       []string{"go-aws-sso", "--config-path", configPath, "refresh", "--portal", "streamco"},
			wantName:   "streamco",
			wantURL:    "https://streamco.awsapps.com/start",
			wantRegion: "ap-southeast-2",
		},
		{
			name:       "explicit region override wins over portal region",
			args:       []string{"go-aws-sso", "--config-path", configPath, "--portal", "international", "--region", "us-west-2", "assume"},
			wantName:   "",
			wantURL:    "https://international.awsapps.com/start",
			wantRegion: "us-west-2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app := buildApp()
			var got PortalContext
			for _, cmd := range app.Commands {
				if cmd.Name == "assume" || cmd.Name == "refresh" {
					cmd.Action = func(c *cli.Context) error {
						var err error
						got, err = resolvePortalForCommand(c, false)
						return err
					}
				}
			}
			if err := app.Run(tt.args); err != nil {
				t.Fatalf("app.Run failed: %v", err)
			}
			if got.Name != tt.wantName || got.StartURL != tt.wantURL || got.Region != tt.wantRegion {
				t.Errorf("resolved portal = %+v, want {Name:%s StartURL:%s Region:%s}", got, tt.wantName, tt.wantURL, tt.wantRegion)
			}
			// One-off --portal override must not alter persisted active portal.
			active, err := ReadActivePortal(configPath)
			if err != nil {
				t.Fatal(err)
			}
			if active != "nine" {
				t.Errorf("active portal mutated to %q, want %q", active, "nine")
			}
		})
	}
}

func TestResolvePortalForCommand_SelectionRequired(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.yml")
	cfg := AppConfig{
		Region: "ap-southeast-2",
		Portals: map[string]PortalConfig{
			"alpha": {StartURL: "https://alpha.awsapps.com/start"},
			"beta":  {StartURL: "https://beta.awsapps.com/start"},
		},
	}
	if err := WriteAppConfig(configPath, cfg); err != nil {
		t.Fatal(err)
	}

	flags := flag.NewFlagSet("test", flag.ContinueOnError)
	flags.String("config-path", configPath, "")
	ctx := cli.NewContext(nil, flags, nil)

	// Non-interactive returns descriptive error naming available portals.
	_, err := resolvePortalForCommandWithPrompter(ctx, false, &mockPromptUISelector{})
	if !errors.Is(err, ErrPortalSelectionRequired) {
		t.Fatalf("expected ErrPortalSelectionRequired, got %v", err)
	}
	for _, want := range []string{"alpha", "beta", "--portal", "portal use"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("expected error %q to contain %q", err.Error(), want)
		}
	}

	// Interactive prompts and returns selected portal without persisting .active-portal.
	selector := &mockPromptUISelector{selectIndex: 1}
	portal, err := resolvePortalForCommandWithPrompter(ctx, true, selector)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if selector.selectCalls != 1 {
		t.Errorf("expected 1 prompt call, got %d", selector.selectCalls)
	}
	if portal.Name != "beta" {
		t.Errorf("selected portal = %q, want %q", portal.Name, "beta")
	}
	active, err := ReadActivePortal(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if active != "" {
		t.Errorf("expected active portal not to be persisted on interactive fallback, got %q", active)
	}
}

func TestPortalCommandsLifecycle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	configPath := filepath.Join(t.TempDir(), "config.yml")
	credsPath := filepath.Join(t.TempDir(), "credentials")
	if err := os.WriteFile(credsPath, []byte("[unrelated]\nregion = us-east-1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	oldCreds := CredentialsFilePath
	CredentialsFilePath = credsPath
	defer func() { CredentialsFilePath = oldCreds }()

	var out, errOut bytes.Buffer
	prompter := &mockPromptUISelector{}

	if err := portalAdd(&out, configPath, "nine", "https://nine.awsapps.com/start", "ap-southeast-2", true, false, prompter); err != nil {
		t.Fatalf("portalAdd nine: %v", err)
	}
	if err := portalAdd(&out, configPath, "streamco", "https://streamco.awsapps.com/start", "ap-southeast-2", false, false, prompter); err != nil {
		t.Fatalf("portalAdd streamco: %v", err)
	}
	if err := portalAdd(&out, configPath, "nine", "https://dup.awsapps.com/start", "us-east-1", false, false, prompter); err == nil {
		t.Fatal("expected duplicate portal add to fail")
	}

	// Authenticate only nine in cache to verify list reports status without initiating auth.
	WriteStructToFile(ClientInformation{
		StartUrl:             "https://nine.awsapps.com/start",
		Region:               "ap-southeast-2",
		AccessToken:          "secret-token",
		AccessTokenExpiresAt: time.Now().Add(time.Hour),
	}, PortalCacheFileDestination("https://nine.awsapps.com/start", "ap-southeast-2", "access-token"))

	out.Reset()
	if err := portalList(&out, &errOut, configPath); err != nil {
		t.Fatalf("portalList: %v", err)
	}
	listOut := out.String()
	for _, want := range []string{"PORTAL", "REGION", "AUTHENTICATION", "* nine", "Authenticated", "streamco", "Not authenticated"} {
		if !strings.Contains(listOut, want) {
			t.Errorf("portalList missing %q in:\n%s", want, listOut)
		}
	}

	cfgBeforeUse, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := portalUse(&out, configPath, "streamco", false, prompter); err != nil {
		t.Fatalf("portalUse: %v", err)
	}
	cfgAfterUse, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(cfgBeforeUse) != string(cfgAfterUse) {
		t.Fatal("portalUse must not rewrite YAML configuration")
	}

	// Interactive portal use with omitted name uses selector.
	selector := &mockPromptUISelector{selectIndex: 0}
	out.Reset()
	if err := portalUse(&out, configPath, "", true, selector); err != nil {
		t.Fatalf("portalUse interactive: %v", err)
	}
	if selector.selectCalls != 1 {
		t.Errorf("expected portalUse selector to be invoked once, got %d", selector.selectCalls)
	}
	active, err := ReadActivePortal(configPath)
	if err != nil || active != "nine" {
		t.Fatalf("active portal = %q (err=%v), want nine", active, err)
	}

	out.Reset()
	if err := portalShow(&out, configPath, "", ""); err != nil {
		t.Fatalf("portalShow: %v", err)
	}
	showOut := out.String()
	for _, want := range []string{"Portal:         nine", "Start URL:      https://nine.awsapps.com/start", "Region:         ap-southeast-2", "Default:        true", "Active:         true", "Authentication: Authenticated"} {
		if !strings.Contains(showOut, want) {
			t.Errorf("portalShow missing %q in:\n%s", want, showOut)
		}
	}

	out.Reset()
	if err := portalEdit(&out, configPath, "streamco", "", false, "eu-west-1", true, false, prompter); err != nil {
		t.Fatalf("portalEdit: %v", err)
	}
	editedCfg, err := ReadAppConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if editedCfg.Portals["streamco"].Region != "eu-west-1" || editedCfg.Portals["streamco"].StartURL != "https://streamco.awsapps.com/start" {
		t.Fatalf("unexpected edited portal: %+v", editedCfg.Portals["streamco"])
	}

	out.Reset()
	if err := portalRemove(&out, configPath, "nine"); err != nil {
		t.Fatalf("portalRemove: %v", err)
	}
	removeOut := out.String()
	for _, want := range []string{"Cleared active portal state", "Cleared default-portal", "AWS credential profiles were not modified"} {
		if !strings.Contains(removeOut, want) {
			t.Errorf("portalRemove missing %q in:\n%s", want, removeOut)
		}
	}
	activeAfterRemove, err := ReadActivePortal(configPath)
	if err != nil || activeAfterRemove != "" {
		t.Fatalf("expected active portal cleared after remove, got %q (err=%v)", activeAfterRemove, err)
	}
	credsAfter, err := os.ReadFile(credsPath)
	if err != nil || !strings.Contains(string(credsAfter), "[unrelated]") {
		t.Fatalf("portalRemove modified AWS credentials file: %q (err=%v)", string(credsAfter), err)
	}
}

func TestStartForPortal_PinsCredentialProcessAndLastUsage(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("TMPDIR", t.TempDir())

	oldCreds := CredentialsFilePath
	CredentialsFilePath = filepath.Join(t.TempDir(), "credentials")
	defer func() { CredentialsFilePath = oldCreds }()

	configPath := filepath.Join(t.TempDir(), "config.yml")
	portal := PortalContext{Name: "nine", StartURL: "https://nine.awsapps.com/start", Region: "ap-southeast-2"}
	WriteStructToFile(ClientInformation{
		StartUrl:             portal.StartURL,
		Region:               portal.Region,
		AccessToken:          "token-nine",
		AccessTokenExpiresAt: time.Now().Add(time.Hour),
	}, PortalCacheFileDestination(portal.StartURL, portal.Region, "access-token"))

	exp := time.Now().Add(time.Hour).UnixMilli()
	ssoClient := mockSSOClient{
		GetRoleCredentialsOutput: sso.GetRoleCredentialsOutput{RoleCredentials: &sso.RoleCredentials{
			AccessKeyId: aws.String("AKIA"), SecretAccessKey: aws.String("SECRET"),
			SessionToken: aws.String("SESSION"), Expiration: &exp,
		}},
		ListAccountsOutput: sso.ListAccountsOutput{AccountList: []*sso.AccountInfo{
			{AccountId: aws.String("036646201283"), AccountName: aws.String("Nine Prod")},
		}},
		ListAccountRolesOutput: sso.ListAccountRolesOutput{RoleList: []*sso.RoleInfo{
			{AccountId: aws.String("036646201283"), RoleName: aws.String("read-only")},
		}},
	}

	startForPortal(nil, ssoClient, Time{}, portal, "nine-ro", configPath, false, true, &mockPromptUISelector{})

	creds, err := os.ReadFile(CredentialsFilePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--portal nine", "--start-url https://nine.awsapps.com/start", "--region ap-southeast-2", "assume -q -a 036646201283 -n read-only -p nine-ro"} {
		if !strings.Contains(string(creds), want) {
			t.Errorf("credentials missing %q:\n%s", want, string(creds))
		}
	}

	lastUsagePath := PortalCacheFileDestination(portal.StartURL, portal.Region, "last-usage")
	if _, err := os.Stat(lastUsagePath); err != nil {
		t.Fatalf("expected portal-scoped last-usage at %s: %v", lastUsagePath, err)
	}
}

func TestRefreshForPortal_RetriesOn401AndIsolatesOtherPortals(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("TMPDIR", t.TempDir())

	oldCreds := CredentialsFilePath
	CredentialsFilePath = filepath.Join(t.TempDir(), "credentials")
	defer func() { CredentialsFilePath = oldCreds }()

	configPath := filepath.Join(t.TempDir(), "config.yml")
	portalA := PortalContext{Name: "a", StartURL: "https://a.awsapps.com/start", Region: "ap-southeast-2"}
	portalB := PortalContext{Name: "b", StartURL: "https://b.awsapps.com/start", Region: "eu-west-1"}

	WriteStructToFile(ClientInformation{
		StartUrl: portalA.StartURL, Region: portalA.Region, AccessToken: "stale-token-a",
		AccessTokenExpiresAt: time.Now().Add(time.Hour),
	}, PortalCacheFileDestination(portalA.StartURL, portalA.Region, "access-token"))
	WriteStructToFile(ClientInformation{
		StartUrl: portalB.StartURL, Region: portalB.Region, AccessToken: "valid-token-b",
		AccessTokenExpiresAt: time.Now().Add(time.Hour),
	}, PortalCacheFileDestination(portalB.StartURL, portalB.Region, "access-token"))
	SaveUsageInformationForPortal(portalA, configPath, "111111111111", "Account A", "RoleA")

	calls := 0
	req := &sso.GetRoleCredentialsInput{}
	exp := time.Now().Add(time.Hour).UnixMilli()
	ssoClient := mockSSOClient{
		Calls:         &calls,
		ReceivedInput: req,
		ErrOnce:       awserr.NewRequestFailure(awserr.New("UnauthorizedException", "expired", nil), 401, "req-1"),
		GetRoleCredentialsOutput: sso.GetRoleCredentialsOutput{RoleCredentials: &sso.RoleCredentials{
			AccessKeyId: aws.String("AKIA-NEW"), SecretAccessKey: aws.String("SECRET"),
			SessionToken: aws.String("SESSION"), Expiration: &exp,
		}},
	}
	expires := int64(0)
	oidcClient := mockSSOOIDCClient{
		CreateTokenOutput: ssooidc.CreateTokenOutput{AccessToken: aws.String("fresh-token-a")},
		RegisterClientOutput: ssooidc.RegisterClientOutput{
			ClientId: aws.String("cid"), ClientSecret: aws.String("csec"), ClientSecretExpiresAt: &expires,
		},
		StartDeviceAuthorizationOutput: ssooidc.StartDeviceAuthorizationOutput{
			DeviceCode: aws.String("dcode"), VerificationUriComplete: aws.String("https://verify"),
		},
	}

	LoadRuntimeConfig(true)
	RefreshCredentialsForPortal(oidcClient, ssoClient, Time{}, portalA, "profile-a", configPath, true, &mockPromptUISelector{})

	if calls != 2 {
		t.Fatalf("expected 2 GetRoleCredentials calls (401 retry), got %d", calls)
	}
	if aws.StringValue(req.AccessToken) != "fresh-token-a" {
		t.Errorf("retry used token %q, want fresh-token-a", aws.StringValue(req.AccessToken))
	}
	// Portal B's token must remain untouched.
	infoB, err := ReadClientInformation(PortalCacheFileDestination(portalB.StartURL, portalB.Region, "access-token"))
	if err != nil || infoB.AccessToken != "valid-token-b" {
		t.Fatalf("portal B cache was affected: %+v (err=%v)", infoB, err)
	}
}

func TestPortalAddAndEditFlagOrder(t *testing.T) {
	oldStdinTTY := stdinIsTerminal
	oldStdoutTTY := stdoutIsTerminal
	stdinIsTerminal = func() bool { return true }
	stdoutIsTerminal = func() bool { return true }
	defer func() {
		stdinIsTerminal = oldStdinTTY
		stdoutIsTerminal = oldStdoutTTY
	}()

	addCases := []struct {
		name        string
		args        func(configPath string) []string
		wantDefault string
		wantURL     string
		wantRegion  string
	}{
		{
			name: "flags after name",
			args: func(configPath string) []string {
				return []string{"go-aws-sso", "--config-path", configPath, "portal", "add", "blah", "--start-url", "https://www.example.com", "--region", "ap-southeast-2"}
			},
			wantURL:    "https://www.example.com",
			wantRegion: "ap-southeast-2",
		},
		{
			name: "equals syntax and default after name",
			args: func(configPath string) []string {
				return []string{"go-aws-sso", "--config-path", configPath, "portal", "add", "blah", "--start-url=https://www.example.com", "--region=ap-southeast-2", "--default"}
			},
			wantDefault: "blah",
			wantURL:     "https://www.example.com",
			wantRegion:  "ap-southeast-2",
		},
		{
			name: "short flags after name",
			args: func(configPath string) []string {
				return []string{"go-aws-sso", "--config-path", configPath, "portal", "add", "blah", "-u", "https://www.example.com", "-r", "ap-southeast-2"}
			},
			wantURL:    "https://www.example.com",
			wantRegion: "ap-southeast-2",
		},
		{
			name: "flags before name",
			args: func(configPath string) []string {
				return []string{"go-aws-sso", "--config-path", configPath, "portal", "add", "--start-url", "https://www.example.com", "--region", "ap-southeast-2", "blah"}
			},
			wantURL:    "https://www.example.com",
			wantRegion: "ap-southeast-2",
		},
		{
			name: "flags before double-dash name",
			args: func(configPath string) []string {
				return []string{"go-aws-sso", "portal", "add", "--config-path", configPath, "-u=https://www.example.com", "-r=ap-southeast-2", "--default=true", "--", "blah"}
			},
			wantDefault: "blah",
			wantURL:     "https://www.example.com",
			wantRegion:  "ap-southeast-2",
		},
	}

	for _, tt := range addCases {
		t.Run("add/"+tt.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "config.yml")
			app := buildApp()
			if err := app.Run(tt.args(configPath)); err != nil {
				t.Fatalf("app.Run failed: %v", err)
			}
			cfg, err := ReadAppConfig(configPath)
			if err != nil {
				t.Fatalf("ReadAppConfig failed: %v", err)
			}
			got, ok := cfg.Portals["blah"]
			if !ok {
				t.Fatalf("expected portal %q in config, got %+v", "blah", cfg.Portals)
			}
			if got.StartURL != tt.wantURL || got.Region != tt.wantRegion {
				t.Errorf("portal = %+v, want {StartURL:%s Region:%s}", got, tt.wantURL, tt.wantRegion)
			}
			if cfg.DefaultPortal != tt.wantDefault {
				t.Errorf("DefaultPortal = %q, want %q", cfg.DefaultPortal, tt.wantDefault)
			}
		})
	}

	t.Run("edit/region after name", func(t *testing.T) {
		oldStdin := stdinIsTerminal
		stdinIsTerminal = func() bool { return false }
		defer func() { stdinIsTerminal = oldStdin }()

		configPath := filepath.Join(t.TempDir(), "config.yml")
		if err := WriteAppConfig(configPath, AppConfig{
			Portals: map[string]PortalConfig{
				"blah": {StartURL: "https://www.example.com", Region: "ap-southeast-2"},
			},
		}); err != nil {
			t.Fatal(err)
		}

		app := buildApp()
		args := []string{"go-aws-sso", "--config-path", configPath, "portal", "edit", "blah", "--region", "eu-west-1"}
		if err := app.Run(args); err != nil {
			t.Fatalf("app.Run failed: %v", err)
		}
		cfg, err := ReadAppConfig(configPath)
		if err != nil {
			t.Fatal(err)
		}
		got := cfg.Portals["blah"]
		if got.StartURL != "https://www.example.com" || got.Region != "eu-west-1" {
			t.Errorf("edited portal = %+v, want {StartURL:https://www.example.com Region:eu-west-1}", got)
		}
	})

	t.Run("edit/config-path and short flags after name", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.yml")
		if err := WriteAppConfig(configPath, AppConfig{
			Portals: map[string]PortalConfig{
				"blah": {StartURL: "https://www.example.com", Region: "ap-southeast-2"},
			},
		}); err != nil {
			t.Fatal(err)
		}

		app := buildApp()
		args := []string{"go-aws-sso", "portal", "edit", "blah", "--config-path", configPath, "-u", "https://updated.example.com", "-r=us-west-2"}
		if err := app.Run(args); err != nil {
			t.Fatalf("app.Run failed: %v", err)
		}
		cfg, err := ReadAppConfig(configPath)
		if err != nil {
			t.Fatal(err)
		}
		got := cfg.Portals["blah"]
		if got.StartURL != "https://updated.example.com" || got.Region != "us-west-2" {
			t.Errorf("edited portal = %+v, want {StartURL:https://updated.example.com Region:us-west-2}", got)
		}
	})

	errCases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "add extra positional arg",
			args:    []string{"go-aws-sso", "portal", "add", "blah", "extra", "--start-url", "https://www.example.com"},
			wantErr: "unexpected extra argument",
		},
		{
			name:    "edit extra positional arg after double-dash",
			args:    []string{"go-aws-sso", "portal", "edit", "blah", "--", "--region", "eu-west-1"},
			wantErr: "unexpected extra argument",
		},
		{
			name:    "add unknown flag after name",
			args:    []string{"go-aws-sso", "portal", "add", "blah", "--start-ur", "https://www.example.com"},
			wantErr: "unknown flag: --start-ur",
		},
		{
			name:    "edit unknown flag default",
			args:    []string{"go-aws-sso", "portal", "edit", "blah", "--default"},
			wantErr: "unknown flag: --default",
		},
		{
			name:    "add missing flag value",
			args:    []string{"go-aws-sso", "portal", "add", "blah", "--region"},
			wantErr: "requires a value",
		},
		{
			name:    "add invalid default boolean",
			args:    []string{"go-aws-sso", "portal", "add", "blah", "--default=maybe"},
			wantErr: "invalid boolean value",
		},
	}

	for _, tt := range errCases {
		t.Run("error/"+tt.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "config.yml")
			args := append([]string{tt.args[0], "--config-path", configPath}, tt.args[1:]...)
			app := buildApp()
			err := app.Run(args)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %q, want substring %q", err.Error(), tt.wantErr)
			}
		})
	}

	for _, sub := range []string{"add", "edit"} {
		t.Run("help/"+sub, func(t *testing.T) {
			var buf bytes.Buffer
			app := buildApp()
			app.Writer = &buf
			if err := app.Run([]string{"go-aws-sso", "portal", sub, "--help"}); err != nil {
				t.Fatalf("portal %s --help failed: %v", sub, err)
			}
			out := buf.String()
			for _, want := range []string{"portal " + sub, "--start-url", "--region"} {
				if !strings.Contains(out, want) {
					t.Errorf("portal %s --help missing %q in:\n%s", sub, want, out)
				}
			}
		})
	}
}

type tabSwitchMockPrompt struct {
	tabResponses []struct {
		index int
		err   error
	}
	tabCalls    int
	selectIndex int
	selectCalls int
}

func (m *tabSwitchMockPrompt) Select(_ string, _ []string, _ func(input string, index int) bool) (int, string) {
	m.selectCalls++
	return m.selectIndex, ""
}

func (m *tabSwitchMockPrompt) Prompt(_ string, _ string) string {
	return ""
}

func (m *tabSwitchMockPrompt) SelectOrSwitchPortal(_ string, _ []string, _ func(input string, index int) bool) (int, string, error) {
	if m.tabCalls >= len(m.tabResponses) {
		return 0, "", errors.New("unexpected extra SelectOrSwitchPortal call")
	}
	resp := m.tabResponses[m.tabCalls]
	m.tabCalls++
	return resp.index, "", resp.err
}

func TestRunInteractivePortalFlowSwitchesPortalWithTab(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	prevCreds := CredentialsFilePath
	CredentialsFilePath = filepath.Join(t.TempDir(), "credentials")
	defer func() { CredentialsFilePath = prevCreds }()

	configPath := filepath.Join(t.TempDir(), "config.yml")
	cfg := AppConfig{
		Portals: map[string]PortalConfig{
			"nine":     {StartURL: "https://nine.awsapps.com/start", Region: "ap-southeast-2"},
			"streamco": {StartURL: "https://streamco.awsapps.com/start", Region: "us-east-1"},
		},
	}
	if err := WriteAppConfig(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := WriteActivePortal(configPath, "nine"); err != nil {
		t.Fatal(err)
	}

	// Pre-populate valid cached tokens for both portals so no OIDC browser flow runs.
	for _, p := range []struct {
		startURL string
		region   string
		token    string
	}{
		{"https://nine.awsapps.com/start", "ap-southeast-2", "token-nine"},
		{"https://streamco.awsapps.com/start", "us-east-1", "token-streamco"},
	} {
		WriteStructToFile(ClientInformation{
			StartUrl:             p.startURL,
			Region:               p.region,
			AccessToken:          p.token,
			AccessTokenExpiresAt: time.Now().Add(time.Hour),
		}, PortalCacheFileDestination(p.startURL, p.region, "access-token"))
	}

	var initRegions []string
	var gotRoleReq sso.GetRoleCredentialsInput
	initClients := func(region string) (ssooidciface.SSOOIDCAPI, ssoiface.SSOAPI) {
		initRegions = append(initRegions, region)
		switch region {
		case "ap-southeast-2":
			return mockSSOOIDCClient{}, mockSSOClient{
				ListAccountsOutput: sso.ListAccountsOutput{
					AccountList: []*sso.AccountInfo{
						{AccountId: aws.String("111111111111"), AccountName: aws.String("nine-acct")},
					},
				},
			}
		case "us-east-1":
			return mockSSOOIDCClient{}, mockSSOClient{
				ReceivedInput: &gotRoleReq,
				ListAccountsOutput: sso.ListAccountsOutput{
					AccountList: []*sso.AccountInfo{
						{AccountId: aws.String("222222222222"), AccountName: aws.String("streamco-acct")},
					},
				},
				ListAccountRolesOutput: sso.ListAccountRolesOutput{
					RoleList: []*sso.RoleInfo{
						{AccountId: aws.String("222222222222"), RoleName: aws.String("StreamcoAdmin")},
					},
				},
				GetRoleCredentialsOutput: sso.GetRoleCredentialsOutput{
					RoleCredentials: &sso.RoleCredentials{
						AccessKeyId:     aws.String("AKIASTREAMCO"),
						SecretAccessKey: aws.String("secret"),
						SessionToken:    aws.String("session"),
						Expiration:      aws.Int64(time.Now().Add(time.Hour).UnixMilli()),
					},
				},
			}
		default:
			t.Fatalf("unexpected region %q", region)
			return nil, nil
		}
	}

	initialPortal, err := ResolvePortal(cfg, PortalResolveOptions{
		ExplicitPortal: "nine",
		ConfigPath:     configPath,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Press Tab on nine -> switch to streamco -> select streamco account #0.
	selector := &tabSwitchMockPrompt{
		tabResponses: []struct {
			index int
			err   error
		}{
			{err: ErrSwitchPortal},
			{index: 0, err: nil},
		},
	}

	err = runInteractivePortalFlow(
		cfg,
		initialPortal,
		SortedPortalNames(cfg),
		mockTime{},
		"streamco-dev",
		configPath,
		false, // persist=false -> credential_process
		false,
		false,
		selector,
		initClients,
	)
	if err != nil {
		t.Fatalf("runInteractivePortalFlow failed: %v", err)
	}

	if !reflect.DeepEqual(initRegions, []string{"ap-southeast-2", "us-east-1"}) {
		t.Errorf("initClients regions = %v, want [ap-southeast-2 us-east-1]", initRegions)
	}
	if aws.StringValue(gotRoleReq.AccountId) != "222222222222" ||
		aws.StringValue(gotRoleReq.RoleName) != "StreamcoAdmin" ||
		aws.StringValue(gotRoleReq.AccessToken) != "token-streamco" {
		t.Errorf("GetRoleCredentials input = {account:%q role:%q token:%q}, want streamco values",
			aws.StringValue(gotRoleReq.AccountId), aws.StringValue(gotRoleReq.RoleName), aws.StringValue(gotRoleReq.AccessToken))
	}

	credsBytes, err := os.ReadFile(CredentialsFilePath)
	if err != nil {
		t.Fatal(err)
	}
	creds := string(credsBytes)
	for _, want := range []string{
		"[streamco-dev]",
		"region             = us-east-1",
		"credential_process =",
		"--portal streamco",
		"--start-url https://streamco.awsapps.com/start",
		"--region us-east-1",
		"-a 222222222222",
		"-n StreamcoAdmin",
		"-p streamco-dev",
	} {
		if !strings.Contains(creds, want) {
			t.Errorf("credentials file missing %q:\n%s", want, creds)
		}
	}

	// Ensure .active-portal was NOT mutated.
	active, err := ReadActivePortal(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if active != "nine" {
		t.Errorf("active portal = %q, want %q (must not mutate .active-portal)", active, "nine")
	}
}

type trackingOIDCClient struct {
	ssooidciface.SSOOIDCAPI
	token         string
	onRegister    func()
	onCreate      func()
	registerCalls *int
	createCalls   *int
}

func (m trackingOIDCClient) RegisterClient(_ *ssooidc.RegisterClientInput) (*ssooidc.RegisterClientOutput, error) {
	if m.registerCalls != nil {
		*m.registerCalls++
	}
	if m.onRegister != nil {
		m.onRegister()
	}
	expires := int64(0)
	return &ssooidc.RegisterClientOutput{
		ClientId:              aws.String("cid"),
		ClientSecret:          aws.String("csec"),
		ClientSecretExpiresAt: &expires,
	}, nil
}

func (m trackingOIDCClient) StartDeviceAuthorization(_ *ssooidc.StartDeviceAuthorizationInput) (*ssooidc.StartDeviceAuthorizationOutput, error) {
	return &ssooidc.StartDeviceAuthorizationOutput{
		DeviceCode:              aws.String("dcode"),
		VerificationUriComplete: aws.String("https://verify"),
	}, nil
}

func (m trackingOIDCClient) CreateToken(_ *ssooidc.CreateTokenInput) (*ssooidc.CreateTokenOutput, error) {
	if m.createCalls != nil {
		*m.createCalls++
	}
	if m.onCreate != nil {
		m.onCreate()
	}
	return &ssooidc.CreateTokenOutput{
		AccessToken: aws.String(m.token),
	}, nil
}

type trackingSSOClient struct {
	ssoiface.SSOAPI
	listAccountsFn           func(in *sso.ListAccountsInput) (*sso.ListAccountsOutput, error)
	listAccountRolesOutput   sso.ListAccountRolesOutput
	getRoleCredentialsOutput sso.GetRoleCredentialsOutput
	gotRoleReq               *sso.GetRoleCredentialsInput
}

func (m trackingSSOClient) ListAccounts(in *sso.ListAccountsInput) (*sso.ListAccountsOutput, error) {
	return m.listAccountsFn(in)
}

func (m trackingSSOClient) ListAccountRoles(_ *sso.ListAccountRolesInput) (*sso.ListAccountRolesOutput, error) {
	return &m.listAccountRolesOutput, nil
}

func (m trackingSSOClient) GetRoleCredentials(in *sso.GetRoleCredentialsInput) (*sso.GetRoleCredentialsOutput, error) {
	if m.gotRoleReq != nil {
		*m.gotRoleReq = *in
	}
	return &m.getRoleCredentialsOutput, nil
}

func captureMainStdout(t *testing.T, fn func()) string {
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

func setupInteractivePortalTestEnv(t *testing.T) (AppConfig, PortalContext, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("TMPDIR", t.TempDir())

	prevCreds := CredentialsFilePath
	CredentialsFilePath = filepath.Join(t.TempDir(), "credentials")
	t.Cleanup(func() { CredentialsFilePath = prevCreds })

	configPath := filepath.Join(t.TempDir(), "config.yml")
	cfg := AppConfig{
		Portals: map[string]PortalConfig{
			"nine":     {StartURL: "https://nine.awsapps.com/start", Region: "ap-southeast-2"},
			"streamco": {StartURL: "https://streamco.awsapps.com/start", Region: "us-east-1"},
		},
	}
	if err := WriteAppConfig(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := WriteActivePortal(configPath, "nine"); err != nil {
		t.Fatal(err)
	}

	initialPortal, err := ResolvePortal(cfg, PortalResolveOptions{
		ExplicitPortal: "nine",
		ConfigPath:     configPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	return cfg, initialPortal, configPath
}

func TestRunInteractivePortalFlowCachesSessionsAcrossTabBack(t *testing.T) {
	cfg, initialPortal, configPath := setupInteractivePortalTestEnv(t)

	var initRegions []string
	registerCalls := map[string]int{}
	createCalls := map[string]int{}
	var gotRoleReq sso.GetRoleCredentialsInput
	exp := time.Now().Add(time.Hour).UnixMilli()

	initClients := func(region string) (ssooidciface.SSOOIDCAPI, ssoiface.SSOAPI) {
		initRegions = append(initRegions, region)
		switch region {
		case "ap-southeast-2":
			return trackingOIDCClient{
					token:      "token-nine",
					onRegister: func() { registerCalls[region]++ },
					onCreate:   func() { createCalls[region]++ },
				}, trackingSSOClient{
					gotRoleReq: &gotRoleReq,
					listAccountsFn: func(_ *sso.ListAccountsInput) (*sso.ListAccountsOutput, error) {
						return &sso.ListAccountsOutput{
							AccountList: []*sso.AccountInfo{
								{AccountId: aws.String("111111111111"), AccountName: aws.String("nine-acct")},
							},
						}, nil
					},
					listAccountRolesOutput: sso.ListAccountRolesOutput{
						RoleList: []*sso.RoleInfo{
							{AccountId: aws.String("111111111111"), RoleName: aws.String("NineAdmin")},
						},
					},
					getRoleCredentialsOutput: sso.GetRoleCredentialsOutput{
						RoleCredentials: &sso.RoleCredentials{
							AccessKeyId:     aws.String("AKIANINE"),
							SecretAccessKey: aws.String("secret"),
							SessionToken:    aws.String("session"),
							Expiration:      &exp,
						},
					},
				}
		case "us-east-1":
			// Remove nine's disk cache before streamco runs; tabbing back must still reuse nine's cached session without re-auth.
			if err := RemovePortalTokenCache("https://nine.awsapps.com/start", "ap-southeast-2", configPath); err != nil {
				t.Fatalf("remove nine token cache: %v", err)
			}
			return trackingOIDCClient{
					token:      "token-streamco",
					onRegister: func() { registerCalls[region]++ },
					onCreate:   func() { createCalls[region]++ },
				}, trackingSSOClient{
					listAccountsFn: func(_ *sso.ListAccountsInput) (*sso.ListAccountsOutput, error) {
						return &sso.ListAccountsOutput{
							AccountList: []*sso.AccountInfo{
								{AccountId: aws.String("222222222222"), AccountName: aws.String("streamco-acct")},
							},
						}, nil
					},
				}
		default:
			t.Fatalf("unexpected region %q", region)
			return nil, nil
		}
	}

	selector := &tabSwitchMockPrompt{
		tabResponses: []struct {
			index int
			err   error
		}{
			{err: ErrSwitchPortal}, // nine -> streamco
			{err: ErrSwitchPortal}, // streamco -> nine
			{index: 0, err: nil},   // select nine account #0
		},
	}

	err := runInteractivePortalFlow(
		cfg,
		initialPortal,
		SortedPortalNames(cfg),
		Time{},
		"nine-dev",
		configPath,
		false,
		true, // headless so no browser is launched
		false,
		selector,
		initClients,
	)
	if err != nil {
		t.Fatalf("runInteractivePortalFlow failed: %v", err)
	}

	if !reflect.DeepEqual(initRegions, []string{"ap-southeast-2", "us-east-1"}) {
		t.Errorf("initClients regions = %v, want [ap-southeast-2 us-east-1]", initRegions)
	}
	if registerCalls["ap-southeast-2"] != 1 || registerCalls["us-east-1"] != 1 {
		t.Errorf("RegisterClient calls = %v, want 1 per portal", registerCalls)
	}
	if createCalls["ap-southeast-2"] != 1 || createCalls["us-east-1"] != 1 {
		t.Errorf("CreateToken calls = %v, want 1 per portal", createCalls)
	}
	if aws.StringValue(gotRoleReq.AccountId) != "111111111111" ||
		aws.StringValue(gotRoleReq.RoleName) != "NineAdmin" ||
		aws.StringValue(gotRoleReq.AccessToken) != "token-nine" {
		t.Errorf("GetRoleCredentials input = {account:%q role:%q token:%q}, want nine cached session",
			aws.StringValue(gotRoleReq.AccountId), aws.StringValue(gotRoleReq.RoleName), aws.StringValue(gotRoleReq.AccessToken))
	}
}

func TestRunInteractivePortalFlowRetriesOn401AndUpdatesSession(t *testing.T) {
	cfg, initialPortal, configPath := setupInteractivePortalTestEnv(t)

	WriteStructToFile(ClientInformation{
		StartUrl:             "https://nine.awsapps.com/start",
		Region:               "ap-southeast-2",
		AccessToken:          "stale-token-nine",
		AccessTokenExpiresAt: time.Now().Add(time.Hour),
	}, PortalCacheFileDestination("https://nine.awsapps.com/start", "ap-southeast-2", "access-token"))
	WriteStructToFile(ClientInformation{
		StartUrl:             "https://streamco.awsapps.com/start",
		Region:               "us-east-1",
		AccessToken:          "token-streamco",
		AccessTokenExpiresAt: time.Now().Add(time.Hour),
	}, PortalCacheFileDestination("https://streamco.awsapps.com/start", "us-east-1", "access-token"))

	var initRegions []string
	var nineListTokens []string
	nineRegisterCalls := 0
	nineCreateCalls := 0
	var gotRoleReq sso.GetRoleCredentialsInput
	exp := time.Now().Add(time.Hour).UnixMilli()

	initClients := func(region string) (ssooidciface.SSOOIDCAPI, ssoiface.SSOAPI) {
		initRegions = append(initRegions, region)
		switch region {
		case "ap-southeast-2":
			return trackingOIDCClient{
					token:         "fresh-token-nine",
					registerCalls: &nineRegisterCalls,
					createCalls:   &nineCreateCalls,
				}, trackingSSOClient{
					gotRoleReq: &gotRoleReq,
					listAccountsFn: func(in *sso.ListAccountsInput) (*sso.ListAccountsOutput, error) {
						nineListTokens = append(nineListTokens, aws.StringValue(in.AccessToken))
						if len(nineListTokens) == 1 {
							return nil, awserr.NewRequestFailure(awserr.New("UnauthorizedException", "expired", nil), 401, "req-1")
						}
						return &sso.ListAccountsOutput{
							AccountList: []*sso.AccountInfo{
								{AccountId: aws.String("111111111111"), AccountName: aws.String("nine-acct")},
							},
						}, nil
					},
					listAccountRolesOutput: sso.ListAccountRolesOutput{
						RoleList: []*sso.RoleInfo{
							{AccountId: aws.String("111111111111"), RoleName: aws.String("NineAdmin")},
						},
					},
					getRoleCredentialsOutput: sso.GetRoleCredentialsOutput{
						RoleCredentials: &sso.RoleCredentials{
							AccessKeyId:     aws.String("AKIANINE"),
							SecretAccessKey: aws.String("secret"),
							SessionToken:    aws.String("session"),
							Expiration:      &exp,
						},
					},
				}
		case "us-east-1":
			return trackingOIDCClient{token: "unused"}, trackingSSOClient{
				listAccountsFn: func(_ *sso.ListAccountsInput) (*sso.ListAccountsOutput, error) {
					return &sso.ListAccountsOutput{
						AccountList: []*sso.AccountInfo{
							{AccountId: aws.String("222222222222"), AccountName: aws.String("streamco-acct")},
						},
					}, nil
				},
			}
		default:
			t.Fatalf("unexpected region %q", region)
			return nil, nil
		}
	}

	selector := &tabSwitchMockPrompt{
		tabResponses: []struct {
			index int
			err   error
		}{
			{err: ErrSwitchPortal}, // nine (after 401 retry) -> streamco
			{err: ErrSwitchPortal}, // streamco -> nine (reuses updated sess.clientInfo)
			{index: 0, err: nil},   // select nine account #0
		},
	}

	err := runInteractivePortalFlow(
		cfg,
		initialPortal,
		SortedPortalNames(cfg),
		Time{},
		"nine-dev",
		configPath,
		false,
		true,
		false,
		selector,
		initClients,
	)
	if err != nil {
		t.Fatalf("runInteractivePortalFlow failed: %v", err)
	}

	if !reflect.DeepEqual(initRegions, []string{"ap-southeast-2", "us-east-1"}) {
		t.Errorf("initClients regions = %v, want [ap-southeast-2 us-east-1]", initRegions)
	}
	if !reflect.DeepEqual(nineListTokens, []string{"stale-token-nine", "fresh-token-nine", "fresh-token-nine"}) {
		t.Errorf("nine ListAccounts tokens = %v, want [stale-token-nine fresh-token-nine fresh-token-nine]", nineListTokens)
	}
	if nineRegisterCalls != 1 || nineCreateCalls != 1 {
		t.Errorf("nine auth calls: register=%d create=%d, want 1 and 1", nineRegisterCalls, nineCreateCalls)
	}
	if aws.StringValue(gotRoleReq.AccessToken) != "fresh-token-nine" {
		t.Errorf("GetRoleCredentials token = %q, want fresh-token-nine", aws.StringValue(gotRoleReq.AccessToken))
	}
	cachedNine, err := ReadClientInformation(PortalCacheFileDestination("https://nine.awsapps.com/start", "ap-southeast-2", "access-token"))
	if err != nil || cachedNine.AccessToken != "fresh-token-nine" {
		t.Errorf("nine cached token = %+v (err=%v), want fresh-token-nine", cachedNine, err)
	}
}

func TestRunInteractivePortalFlowRedrawGatingAndOrdering(t *testing.T) {
	const ansiClearPrevLine = "\r\033[1A\033[2K"

	for _, tt := range []struct {
		name  string
		isTTY bool
	}{
		{name: "tty redraws before init and auth", isTTY: true},
		{name: "non-tty skips ANSI redraw", isTTY: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, initialPortal, configPath := setupInteractivePortalTestEnv(t)

			// Cache only nine so switching to streamco triggers initClients + RegisterClient.
			WriteStructToFile(ClientInformation{
				StartUrl:             "https://nine.awsapps.com/start",
				Region:               "ap-southeast-2",
				AccessToken:          "token-nine",
				AccessTokenExpiresAt: time.Now().Add(time.Hour),
			}, PortalCacheFileDestination("https://nine.awsapps.com/start", "ap-southeast-2", "access-token"))

			oldStdoutTTY := stdoutIsTerminal
			stdoutIsTerminal = func() bool { return tt.isTTY }
			t.Cleanup(func() { stdoutIsTerminal = oldStdoutTTY })

			exp := time.Now().Add(time.Hour).UnixMilli()
			initClients := func(region string) (ssooidciface.SSOOIDCAPI, ssoiface.SSOAPI) {
				switch region {
				case "ap-southeast-2":
					return trackingOIDCClient{token: "unused"}, trackingSSOClient{
						listAccountsFn: func(_ *sso.ListAccountsInput) (*sso.ListAccountsOutput, error) {
							return &sso.ListAccountsOutput{
								AccountList: []*sso.AccountInfo{
									{AccountId: aws.String("111111111111"), AccountName: aws.String("nine-acct")},
								},
							}, nil
						},
					}
				case "us-east-1":
					_, _ = os.Stdout.WriteString("INIT_STREAMCO\n")
					return trackingOIDCClient{
							token:      "token-streamco",
							onRegister: func() { _, _ = os.Stdout.WriteString("AUTH_STREAMCO\n") },
						}, trackingSSOClient{
							listAccountsFn: func(_ *sso.ListAccountsInput) (*sso.ListAccountsOutput, error) {
								return &sso.ListAccountsOutput{
									AccountList: []*sso.AccountInfo{
										{AccountId: aws.String("222222222222"), AccountName: aws.String("streamco-acct")},
									},
								}, nil
							},
							listAccountRolesOutput: sso.ListAccountRolesOutput{
								RoleList: []*sso.RoleInfo{
									{AccountId: aws.String("222222222222"), RoleName: aws.String("StreamcoAdmin")},
								},
							},
							getRoleCredentialsOutput: sso.GetRoleCredentialsOutput{
								RoleCredentials: &sso.RoleCredentials{
									AccessKeyId:     aws.String("AKIASTREAMCO"),
									SecretAccessKey: aws.String("secret"),
									SessionToken:    aws.String("session"),
									Expiration:      &exp,
								},
							},
						}
				default:
					t.Fatalf("unexpected region %q", region)
					return nil, nil
				}
			}

			selector := &tabSwitchMockPrompt{
				tabResponses: []struct {
					index int
					err   error
				}{
					{err: ErrSwitchPortal},
					{index: 0, err: nil},
				},
			}

			out := captureMainStdout(t, func() {
				err := runInteractivePortalFlow(
					cfg,
					initialPortal,
					SortedPortalNames(cfg),
					Time{},
					"streamco-dev",
					configPath,
					false,
					true,
					false,
					selector,
					initClients,
				)
				if err != nil {
					t.Fatalf("runInteractivePortalFlow failed: %v", err)
				}
			})

			if !tt.isTTY {
				if strings.Contains(out, ansiClearPrevLine) {
					t.Errorf("non-tty output must not contain ANSI redraw, got %q", out)
				}
				if !strings.Contains(out, "Portal: [nine]  streamco") || !strings.Contains(out, "Portal: nine  [streamco]") {
					t.Errorf("expected both portal lines in output, got %q", out)
				}
				return
			}

			if got := strings.Count(out, ansiClearPrevLine); got != 1 {
				t.Fatalf("ANSI redraw count = %d, want 1; output=%q", got, out)
			}
			firstPortalIdx := strings.Index(out, "Portal: [nine]  streamco")
			redrawIdx := strings.Index(out, ansiClearPrevLine)
			initIdx := strings.Index(out, "INIT_STREAMCO")
			authIdx := strings.Index(out, "AUTH_STREAMCO")
			secondPortalIdx := strings.Index(out, "Portal: nine  [streamco]")
			if !(firstPortalIdx >= 0 && firstPortalIdx < redrawIdx && redrawIdx < initIdx && initIdx < authIdx && authIdx < secondPortalIdx) {
				t.Errorf("unexpected output ordering (first=%d redraw=%d init=%d auth=%d second=%d): %q",
					firstPortalIdx, redrawIdx, initIdx, authIdx, secondPortalIdx, out)
			}
		})
	}
}

func TestConsoleCommand(t *testing.T) {
	t.Run("rejects extra positional args", func(t *testing.T) {
		app := buildApp()
		var buf bytes.Buffer
		app.Writer = &buf
		err := app.Run([]string{"go-aws-sso", "console", "ec2", "s3"})
		if err == nil {
			t.Fatal("expected error for extra positional arguments, got nil")
		}
		if !strings.Contains(err.Error(), "unexpected extra argument") {
			t.Errorf("error = %q, want substring %q", err.Error(), "unexpected extra argument")
		}
	})

	t.Run("logout print works without credentials", func(t *testing.T) {
		t.Setenv("AWS_ACCESS_KEY_ID", "")
		t.Setenv("AWS_SECRET_ACCESS_KEY", "")
		t.Setenv("AWS_SESSION_TOKEN", "")
		t.Setenv("AWS_PROFILE", "")
		t.Setenv("AWS_REGION", "")
		t.Setenv("AWS_DEFAULT_REGION", "")
		t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "missing-config"))
		t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "missing-creds"))

		app := buildApp()
		var buf bytes.Buffer
		app.Writer = &buf
		configPath := filepath.Join(t.TempDir(), "config.yml")
		if err := app.Run([]string{"go-aws-sso", "--config-path", configPath, "console", "--logout", "--print"}); err != nil {
			t.Fatalf("console --logout --print failed: %v", err)
		}
		want := "https://signin.aws.amazon.com/oauth?Action=logout&redirect_uri=https://aws.amazon.com"
		if strings.TrimSpace(buf.String()) != want {
			t.Errorf("output = %q, want %q", buf.String(), want)
		}
	})

	t.Run("logout print govcloud region", func(t *testing.T) {
		app := buildApp()
		var buf bytes.Buffer
		app.Writer = &buf
		configPath := filepath.Join(t.TempDir(), "config.yml")
		if err := app.Run([]string{"go-aws-sso", "--config-path", configPath, "console", "--logout", "--region", "us-gov-west-1", "--print"}); err != nil {
			t.Fatalf("console --logout --region us-gov-west-1 --print failed: %v", err)
		}
		want := "https://signin.amazonaws-us-gov.com/oauth?Action=logout&redirect_uri=https://amazonaws-us-gov.com"
		if strings.TrimSpace(buf.String()) != want {
			t.Errorf("output = %q, want %q", buf.String(), want)
		}
	})

	t.Run("flags after service", func(t *testing.T) {
		parsed, err := parseConsoleArgs([]string{"ec2", "--print", "-p", "dev", "--region=us-west-2"})
		if err != nil {
			t.Fatalf("parseConsoleArgs failed: %v", err)
		}
		if parsed.service != "ec2" || !parsed.printOnly || !parsed.profileSet || parsed.profile != "dev" || !parsed.regionSet || parsed.region != "us-west-2" {
			t.Errorf("unexpected parsed args: %+v", parsed)
		}
	})

	t.Run("global headless flag before console", func(t *testing.T) {
		prevConfig := Config
		Config = RuntimeConfig{Headless: false}
		defer func() { Config = prevConfig }()

		t.Setenv("BROWSER", filepath.Join(t.TempDir(), "nonexistent-browser"))
		prevStderr := os.Stderr
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stderr = w
		defer func() { os.Stderr = prevStderr }()

		app := buildApp()
		var buf bytes.Buffer
		app.Writer = &buf
		configPath := filepath.Join(t.TempDir(), "config.yml")
		runErr := app.Run([]string{"go-aws-sso", "--config-path", configPath, "--headless", "console", "--logout"})

		_ = w.Close()
		os.Stderr = prevStderr
		stderrBytes, _ := io.ReadAll(r)
		_ = r.Close()

		if runErr != nil {
			t.Fatalf("--headless console --logout failed: %v", runErr)
		}
		if !Config.Headless {
			t.Error("expected Config.Headless to be true when global --headless is set")
		}
		if len(stderrBytes) != 0 {
			t.Errorf("expected no stderr output in headless mode, got %q", string(stderrBytes))
		}
		want := "https://signin.aws.amazon.com/oauth?Action=logout&redirect_uri=https://aws.amazon.com"
		if strings.TrimSpace(buf.String()) != want {
			t.Errorf("output = %q, want %q", buf.String(), want)
		}
	})

	t.Run("subcommand headless=false overrides global headless", func(t *testing.T) {
		prevConfig := Config
		Config = RuntimeConfig{Headless: false}
		defer func() { Config = prevConfig }()

		t.Setenv("BROWSER", filepath.Join(t.TempDir(), "nonexistent-browser"))
		prevStderr := os.Stderr
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stderr = w
		defer func() { os.Stderr = prevStderr }()

		app := buildApp()
		var buf bytes.Buffer
		app.Writer = &buf
		configPath := filepath.Join(t.TempDir(), "config.yml")
		runErr := app.Run([]string{"go-aws-sso", "--config-path", configPath, "--headless", "console", "--headless=false", "--logout"})

		_ = w.Close()
		os.Stderr = prevStderr
		stderrBytes, _ := io.ReadAll(r)
		_ = r.Close()

		if runErr != nil {
			t.Fatalf("--headless console --headless=false --logout failed: %v", runErr)
		}
		if Config.Headless {
			t.Error("expected Config.Headless to be false when overridden by --headless=false")
		}
		if !strings.Contains(string(stderrBytes), "failed to open browser") {
			t.Errorf("expected browser failure warning on stderr, got %q", string(stderrBytes))
		}
		want := "https://signin.aws.amazon.com/oauth?Action=logout&redirect_uri=https://aws.amazon.com"
		if strings.TrimSpace(buf.String()) != want {
			t.Errorf("output = %q, want %q", buf.String(), want)
		}
	})

	t.Run("global debug flag before console", func(t *testing.T) {
		prevLogger := zap.ReplaceGlobals(zap.NewNop())
		defer prevLogger()

		prevStdout := os.Stdout
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = w
		defer func() { os.Stdout = prevStdout }()

		app := buildApp()
		var buf bytes.Buffer
		app.Writer = &buf
		configPath := filepath.Join(t.TempDir(), "config.yml")
		runErr := app.Run([]string{"go-aws-sso", "--config-path", configPath, "--debug", "console", "--logout", "--print"})

		_ = w.Close()
		os.Stdout = prevStdout
		_, _ = io.ReadAll(r)
		_ = r.Close()

		if runErr != nil {
			t.Fatalf("--debug console --logout --print failed: %v", runErr)
		}
		if !zap.L().Core().Enabled(zapcore.DebugLevel) {
			t.Error("expected debug log level to be enabled when global --debug is set")
		}
		want := "https://signin.aws.amazon.com/oauth?Action=logout&redirect_uri=https://aws.amazon.com"
		if strings.TrimSpace(buf.String()) != want {
			t.Errorf("output = %q, want %q", buf.String(), want)
		}
	})

	t.Run("subcommand debug=false overrides global debug", func(t *testing.T) {
		prevLogger := zap.ReplaceGlobals(zap.NewNop())
		defer prevLogger()

		app := buildApp()
		var buf bytes.Buffer
		app.Writer = &buf
		configPath := filepath.Join(t.TempDir(), "config.yml")
		if err := app.Run([]string{"go-aws-sso", "--config-path", configPath, "--debug", "console", "--debug=false", "--logout", "--print"}); err != nil {
			t.Fatalf("--debug console --debug=false --logout --print failed: %v", err)
		}
		if zap.L().Core().Enabled(zapcore.DebugLevel) {
			t.Error("expected debug log level to be disabled when overridden by --debug=false")
		}
	})

	t.Run("global region flag before console", func(t *testing.T) {
		app := buildApp()
		var buf bytes.Buffer
		app.Writer = &buf
		configPath := filepath.Join(t.TempDir(), "config.yml")
		if err := app.Run([]string{"go-aws-sso", "--config-path", configPath, "--region", "us-gov-west-1", "console", "--logout", "--print"}); err != nil {
			t.Fatalf("--region us-gov-west-1 console --logout --print failed: %v", err)
		}
		want := "https://signin.amazonaws-us-gov.com/oauth?Action=logout&redirect_uri=https://amazonaws-us-gov.com"
		if strings.TrimSpace(buf.String()) != want {
			t.Errorf("output = %q, want %q", buf.String(), want)
		}
	})

	t.Run("parseConsoleArgs edge cases", func(t *testing.T) {
		t.Run("help flag", func(t *testing.T) {
			for _, flagName := range []string{"--help", "-h"} {
				parsed, err := parseConsoleArgs([]string{flagName})
				if err != nil {
					t.Fatalf("parseConsoleArgs(%q) failed: %v", flagName, err)
				}
				if !parsed.showHelp {
					t.Errorf("parseConsoleArgs(%q): expected showHelp=true", flagName)
				}
			}
			if _, err := parseConsoleArgs([]string{"--help=true"}); err == nil {
				t.Error("expected error for --help=true")
			}
		})

		t.Run("invalid bool", func(t *testing.T) {
			for _, arg := range []string{"--print=maybe", "--logout=nope", "--headless=bad", "--debug=2"} {
				_, err := parseConsoleArgs([]string{arg})
				if err == nil {
					t.Errorf("expected error for %q, got nil", arg)
					continue
				}
				if !strings.Contains(err.Error(), "invalid boolean value") {
					t.Errorf("parseConsoleArgs(%q) error = %q, want substring %q", arg, err.Error(), "invalid boolean value")
				}
			}
		})

		t.Run("missing value", func(t *testing.T) {
			for _, arg := range []string{"--profile", "-p", "--region", "-r"} {
				_, err := parseConsoleArgs([]string{arg})
				if err == nil {
					t.Errorf("expected error for %q, got nil", arg)
					continue
				}
				if !strings.Contains(err.Error(), "requires a value") {
					t.Errorf("parseConsoleArgs(%q) error = %q, want substring %q", arg, err.Error(), "requires a value")
				}
			}
		})

		t.Run("unknown flag", func(t *testing.T) {
			_, err := parseConsoleArgs([]string{"--bogus"})
			if err == nil {
				t.Fatal("expected error for --bogus, got nil")
			}
			if !strings.Contains(err.Error(), "unknown flag") {
				t.Errorf("error = %q, want substring %q", err.Error(), "unknown flag")
			}
		})

		t.Run("double dash separator", func(t *testing.T) {
			parsed, err := parseConsoleArgs([]string{"--print", "--", "--not-a-flag"})
			if err != nil {
				t.Fatalf("parseConsoleArgs failed: %v", err)
			}
			if !parsed.printOnly || parsed.service != "--not-a-flag" {
				t.Errorf("unexpected parsed args: %+v", parsed)
			}
		})

		t.Run("tracks explicit false for headless and debug", func(t *testing.T) {
			parsed, err := parseConsoleArgs([]string{"--headless=false", "--debug=false"})
			if err != nil {
				t.Fatalf("parseConsoleArgs failed: %v", err)
			}
			if !parsed.headlessSet || parsed.headless {
				t.Errorf("unexpected headless state: headless=%t headlessSet=%t", parsed.headless, parsed.headlessSet)
			}
			if !parsed.debugSet || parsed.debug {
				t.Errorf("unexpected debug state: debug=%t debugSet=%t", parsed.debug, parsed.debugSet)
			}
		})
	})
}
