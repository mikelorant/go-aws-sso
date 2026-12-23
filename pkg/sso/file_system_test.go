package sso

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"gopkg.in/ini.v1"
)

func Test_isFileExisting(t *testing.T) {

	tempFile, _ := os.CreateTemp("", "used-for-testing")
	t.Run("True if file exists", func(t *testing.T) {
		got := isFileOrFolderExisting(tempFile.Name())
		if got != true {
			t.Errorf("isFileExisting() = %v, want %v", got, true)
		}
	})

	t.Run("False if file does not exist", func(t *testing.T) {
		got := isFileOrFolderExisting("/tmp/not-existing-file.name")
		if got != false {
			t.Errorf("isFileExisting() = %v, want %v", got, true)
		}
	})
}

func TestWriteClientInfoToFile(t *testing.T) {
	type args struct {
		information *ClientInformation
		dest        string
	}
	tests := []struct {
		name string
		args args
	}{
		{name: "Should write client info to file", args: args{
			information: &ClientInformation{
				AccessTokenExpiresAt:    time.Time{},
				AccessToken:             "dummy",
				ClientId:                "dummy",
				ClientSecret:            "dummy",
				ClientSecretExpiresAt:   "dummy",
				DeviceCode:              "dummy",
				VerificationUriComplete: "dummy",
			},
			dest: createTempFile(),
		}},
		{name: "Should write client info to file even when the parent folder doesn't exist", args: args{
			information: &ClientInformation{
				AccessTokenExpiresAt:    time.Time{},
				AccessToken:             "dummy",
				ClientId:                "dummy",
				ClientSecret:            "dummy",
				ClientSecretExpiresAt:   "dummy",
				DeviceCode:              "dummy",
				VerificationUriComplete: "dummy",
			},
			dest: createTempFolder() + "/non-existent/token.json",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			defer os.RemoveAll(tt.args.dest)

			WriteStructToFile(tt.args.information, tt.args.dest)

			_, err := os.Open(tt.args.dest)
			if err != nil {
				t.Errorf("Something went wrong while opening the file: %q,", err)
			}

			got := ClientInformation{}
			content, _ := os.ReadFile(tt.args.dest)
			err = json.Unmarshal(content, &got)
			if err != nil {
				t.Error(err)
			}

			want := *tt.args.information
			if !reflect.DeepEqual(got, want) {
				t.Errorf("File content is not equal. Got: %q, want: %q", got, want)
			}

			if runtime.GOOS != "windows" {
				info, err := os.Stat(tt.args.dest)
				if err != nil {
					t.Fatalf("stat failed: %v", err)
				}
				if perm := info.Mode().Perm(); perm != 0600 {
					t.Errorf("file mode = %o, want 0600", perm)
				}
			}

			entries, err := os.ReadDir(filepath.Dir(tt.args.dest))
			if err != nil {
				t.Fatalf("readdir failed: %v", err)
			}
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".tmp") {
					t.Errorf("leftover temp file after atomic write: %s", e.Name())
				}
			}
		})
	}
}

func createTempFolder() string {
	temp, err := os.MkdirTemp("", "write-client-info-test")
	check(err)
	return temp
}

func createTempFile() string {
	file, err := os.CreateTemp("", "write-client-info-test")
	check(err)
	return file.Name()
}

func TestWriteAWSCredentialsFile(t *testing.T) {

	tmp, _ := os.CreateTemp("", "testCredentials")
	defer os.Remove(tmp.Name())
	CredentialsFilePath = tmp.Name()
	init, _ := ini.Load(CredentialsFilePath)
	initTemplate := CredentialsFileTemplate{
		AwsAccessKeyId:     "dummyAwsAccessKeyId",
		AwsSecretAccessKey: "dummyAwsSecretAccessKey",
		AwsSessionToken:    "dummyAwsSessionToken",
		Region:             "dummyRegion",
	}

	profile := "testProfile"
	section, _ := init.NewSection(profile)
	section.ReflectFrom(&initTemplate)

	want := CredentialsFileTemplate{
		CredentialProcess: "dummy credential process",
		Region:            "eu-central-1",
	}

	t.Run("Already existing section with attributes should be completely replaced by new or adapted section", func(t *testing.T) {

		WriteAWSCredentialsFile(&want, profile)

		gotIni, _ := ini.Load(CredentialsFilePath)
		gotSection, _ := gotIni.GetSection(profile)
		got := CredentialsFileTemplate{}
		gotSection.MapTo(&got)

		if !reflect.DeepEqual(got, want) {
			t.Errorf("got: %q, want: %q", got, want)
		}

		if runtime.GOOS != "windows" {
			info, err := os.Stat(CredentialsFilePath)
			if err != nil {
				t.Fatalf("stat credentials file failed: %v", err)
			}
			if perm := info.Mode().Perm(); perm != 0600 {
				t.Errorf("credentials file mode = %o, want 0600", perm)
			}
		}
	})
}

func TestWriteAWSCredentialsFileCreatesWith0600(t *testing.T) {
	origPath := CredentialsFilePath
	t.Cleanup(func() { CredentialsFilePath = origPath })

	CredentialsFilePath = filepath.Join(t.TempDir(), ".aws", "credentials")
	WriteAWSCredentialsFile(&CredentialsFileTemplate{
		AwsAccessKeyId:     "AKIA",
		AwsSecretAccessKey: "SECRET",
		Region:             "ap-southeast-2",
	}, "portal-a")

	if runtime.GOOS != "windows" {
		info, err := os.Stat(CredentialsFilePath)
		if err != nil {
			t.Fatalf("stat credentials file failed: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0600 {
			t.Errorf("credentials file mode = %o, want 0600", perm)
		}
	}
}

func TestProcessCredentialProcessTemplateWithPortal(t *testing.T) {
	testCases := []struct {
		name        string
		exeName     string
		profile     string
		roleName    string
		accountId   string
		configPath  string
		portalName  string
		startURL    string
		region      string
		pinIdentity bool
		wantUnix    string
		wantWindows string
	}{
		{
			name:        "portal without pinning",
			exeName:     "/opt/homebrew/bin/go-aws-sso",
			profile:     "default",
			roleName:    "read-only",
			accountId:   "036646201283",
			portalName:  "nine",
			startURL:    "https://nine.awsapps.com/start",
			region:      "ap-southeast-2",
			pinIdentity: false,
			wantUnix:    "/opt/homebrew/bin/go-aws-sso --portal nine assume -q -a 036646201283 -n read-only -p default",
			wantWindows: "/opt/homebrew/bin/go-aws-sso --portal nine assume -q -a 036646201283 -n read-only -p default",
		},
		{
			name:        "portal pinned with config path and spaces",
			exeName:     "/Applications/go aws sso/go-aws-sso",
			profile:     "my profile",
			roleName:    "Admin Role",
			accountId:   "123456789012",
			configPath:  "/some dir/portals.yaml",
			portalName:  "nine corp",
			startURL:    "https://nine.awsapps.com/start",
			region:      "ap-southeast-2",
			pinIdentity: true,
			wantUnix:    `'/Applications/go aws sso/go-aws-sso' --config-path '/some dir/portals.yaml' --portal 'nine corp' --start-url https://nine.awsapps.com/start --region ap-southeast-2 assume -q -a 123456789012 -n 'Admin Role' -p 'my profile'`,
			wantWindows: `"/Applications/go aws sso/go-aws-sso" --config-path "/some dir/portals.yaml" --portal "nine corp" --start-url https://nine.awsapps.com/start --region ap-southeast-2 assume -q -a 123456789012 -n "Admin Role" -p "my profile"`,
		},
		{
			name:        "empty portal always pins identity",
			exeName:     "/usr/local/bin/go-aws-sso",
			profile:     "default",
			roleName:    "dev",
			accountId:   "111122223333",
			startURL:    "https://legacy.awsapps.com/start",
			region:      "eu-central-1",
			pinIdentity: false,
			wantUnix:    "/usr/local/bin/go-aws-sso --start-url https://legacy.awsapps.com/start --region eu-central-1 assume -q -a 111122223333 -n dev -p default",
			wantWindows: "/usr/local/bin/go-aws-sso --start-url https://legacy.awsapps.com/start --region eu-central-1 assume -q -a 111122223333 -n dev -p default",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := formatCredentialProcessCommand(
				tc.exeName, tc.profile, tc.roleName, tc.accountId,
				tc.configPath, tc.portalName, tc.startURL, tc.region, tc.pinIdentity,
			)
			want := tc.wantUnix
			if runtime.GOOS == "windows" {
				want = tc.wantWindows
			}
			if got != want {
				t.Errorf("got:  %s\nwant: %s", got, want)
			}
		})
	}

	t.Run("public wrapper preserves absolute executable path", func(t *testing.T) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		got := ProcessCredentialProcessTemplateWithPortal(
			"default", "read-only", "036646201283", "", "nine",
			"https://nine.awsapps.com/start", "ap-southeast-2", true,
		)
		if !filepath.IsAbs(exe) {
			t.Fatalf("expected absolute executable path, got %q", exe)
		}
		if !strings.Contains(got, exe) || !strings.Contains(got, "--portal nine") ||
			!strings.Contains(got, "--start-url https://nine.awsapps.com/start") ||
			!strings.Contains(got, "--region ap-southeast-2") ||
			!strings.HasSuffix(got, "assume -q -a 036646201283 -n read-only -p default") {
			t.Errorf("unexpected credential_process: %s", got)
		}
	})
}

func TestProcessCredentialProcessTemplateWithExeName(t *testing.T) {
	testCases := []struct {
		name                     string
		exeName                  string
		accountId                string
		roleName                 string
		region                   string
		profile                  string
		configPath               string
		fileTemplate             CredentialsFileTemplate
		windowsCredentialProcess string
	}{
		{
			name:       "config path with spaces",
			exeName:    "go-aws-sso",
			accountId:  "accountid",
			roleName:   "rolename",
			region:     "region",
			profile:    "portal-a",
			configPath: "/some directory/portal-a.yaml",
			fileTemplate: CredentialsFileTemplate{
				CredentialProcess: fmt.Sprintf("%s --config-path %s assume -q -a accountid -n rolename -p portal-a", "go-aws-sso", `'/some directory/portal-a.yaml'`),
				Region:            "region",
			},
			windowsCredentialProcess: fmt.Sprintf("%s --config-path %s assume -q -a accountid -n rolename -p portal-a", "go-aws-sso", `"/some directory/portal-a.yaml"`),
		},
		{
			name:      "exe name has special characters",
			exeName:   "@exe#name$",
			accountId: "accountid",
			roleName:  "rolename",
			region:    "region",
			profile:   "default",
			fileTemplate: CredentialsFileTemplate{
				CredentialProcess: fmt.Sprintf("%s assume -q -a accountid -n rolename -p default", `'@exe#name$'`),
				Region:            "region",
			},
			windowsCredentialProcess: fmt.Sprintf("%s assume -q -a accountid -n rolename -p default", `"@exe#name$"`),
		},
		{
			name:      "exe name has spaces",
			exeName:   "e x e name",
			accountId: "accountid",
			roleName:  "rolename",
			region:    "region",
			profile:   "default",
			fileTemplate: CredentialsFileTemplate{
				CredentialProcess: fmt.Sprintf("%s assume -q -a accountid -n rolename -p default", `'e x e name'`),
				Region:            "region",
			},
			windowsCredentialProcess: fmt.Sprintf("%s assume -q -a accountid -n rolename -p default", `"e x e name"`),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if runtime.GOOS == "windows" {
				tc.fileTemplate.CredentialProcess = tc.windowsCredentialProcess
			}
			fileTemplate := processCredentialProcessTemplateWithExeName(
				tc.exeName,
				tc.accountId,
				tc.roleName,
				tc.region,
				tc.profile,
				tc.configPath,
			)
			if fileTemplate != tc.fileTemplate {
				t.Errorf("File template is not equal. Got: %+v, want: %+v", fileTemplate, tc.fileTemplate)
			}
		})
	}
}
