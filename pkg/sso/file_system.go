package sso

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/aws/aws-sdk-go/service/sso"
	"github.com/sergeymakinen/go-quote/unix"
	"github.com/sergeymakinen/go-quote/windows"
	"go.uber.org/zap"
	"gopkg.in/ini.v1"
)

var CredentialsFilePath = GetCredentialsFilePath()

type CredentialsFileTemplate struct {
	AwsAccessKeyId     string `ini:"aws_access_key_id,omitempty"`
	AwsSecretAccessKey string `ini:"aws_secret_access_key,omitempty"`
	AwsSessionToken    string `ini:"aws_session_token,omitempty"`
	CredentialProcess  string `ini:"credential_process,omitempty"`
	Output             string `ini:"output,omitempty"`
	Region             string `ini:"region,omitempty"`
}

func ProcessPersistedCredentialsTemplate(credentials *sso.GetRoleCredentialsOutput, region string) CredentialsFileTemplate {
	profileTemplate := CredentialsFileTemplate{
		AwsAccessKeyId:     *credentials.RoleCredentials.AccessKeyId,
		AwsSecretAccessKey: *credentials.RoleCredentials.SecretAccessKey,
		AwsSessionToken:    *credentials.RoleCredentials.SessionToken,
		Region:             region,
	}

	return profileTemplate
}

// ProcessCredentialProcessTemplate creates a credential process template using the default config path.
func ProcessCredentialProcessTemplate(accountId string, roleName string, region string, profile string) CredentialsFileTemplate {
	return ProcessCredentialProcessTemplateWithConfigPath(accountId, roleName, region, profile, "")
}

// ProcessCredentialProcessTemplateWithConfigPath creates a credential process template using a config path.
func ProcessCredentialProcessTemplateWithConfigPath(accountId string, roleName string, region string, profile string, configPath string) CredentialsFileTemplate {
	exeName, err := os.Executable()
	check(err)
	if configPath != "" {
		configPath, err = filepath.Abs(configPath)
		check(err)
	}
	return processCredentialProcessTemplateWithExeName(exeName, accountId, roleName, region, profile, configPath)
}

// ProcessCredentialProcessTemplateWithPortal builds a credential_process command
// pinned to the originating portal context and optional config path.
func ProcessCredentialProcessTemplateWithPortal(profile, roleName, accountId, configPath, portalName, startURL, region string, pinIdentity bool) string {
	exeName, err := os.Executable()
	check(err)
	if configPath != "" {
		configPath, err = filepath.Abs(configPath)
		check(err)
	}
	return formatCredentialProcessCommand(exeName, profile, roleName, accountId, configPath, portalName, startURL, region, pinIdentity)
}

func formatCredentialProcessCommand(exeName, profile, roleName, accountId, configPath, portalName, startURL, region string, pinIdentity bool) string {
	args := []string{exeName}
	if configPath != "" {
		args = append(args, "--config-path", configPath)
	}
	trimmedPortal := strings.TrimSpace(portalName)
	if trimmedPortal != "" {
		args = append(args, "--portal", trimmedPortal)
	}
	if pinIdentity || trimmedPortal == "" {
		if trimmedStartURL := strings.TrimSpace(startURL); trimmedStartURL != "" {
			args = append(args, "--start-url", trimmedStartURL)
		}
		if trimmedRegion := strings.TrimSpace(region); trimmedRegion != "" {
			args = append(args, "--region", trimmedRegion)
		}
	}
	args = append(args, "assume", "-q", "-a", accountId, "-n", roleName, "-p", profile)
	return strings.Join(quoteCommandArgs(args), " ")
}

func quoteCommandArgs(args []string) []string {
	quoted := make([]string, len(args))
	// Select OS-specific argument quoting for Windows support.
	for i, arg := range args {
		if arg != "" && !strings.ContainsAny(arg, " \t\r\n\"\\$`'&;|<>()!%*?#") {
			quoted[i] = arg
			continue
		}
		if runtime.GOOS == "windows" {
			quoted[i] = windows.Argv.Quote(arg)
		} else {
			quoted[i] = unix.SingleQuote.Quote(arg)
		}
	}
	return quoted
}

func processCredentialProcessTemplateWithExeName(exeName string, accountId string, roleName string, region string, profile string, configPath string) CredentialsFileTemplate {
	return CredentialsFileTemplate{
		CredentialProcess: formatCredentialProcessCommand(exeName, profile, roleName, accountId, configPath, "", "", "", false),
		Region:            region,
	}
}

func GetCredentialsFilePath() string {
	homeDir, err := os.UserHomeDir()
	check(err)
	return homeDir + "/.aws/credentials"
}

func WriteAWSCredentialsFile(template *CredentialsFileTemplate, profile string) {
	if !isFileOrFolderExisting(CredentialsFilePath) {
		createCredentialsFile()
	}
	writeIniFile(template, profile)
}

func createCredentialsFile() {
	dir := path.Dir(CredentialsFilePath)
	err := os.MkdirAll(dir, 0700)
	check(err)
	f, err := os.OpenFile(CredentialsFilePath, os.O_CREATE, 0600)
	check(err)
	defer f.Close()
}

func writeIniFile(template *CredentialsFileTemplate, profile string) {
	cfg, err := ini.Load(CredentialsFilePath)
	check(err)

	recreateSection(template, profile, cfg)

	zap.S().Debugf("Saving ini file to %s", CredentialsFilePath)
	var buf bytes.Buffer
	_, err = cfg.WriteTo(&buf)
	check(err)
	err = writeFileAtomic(CredentialsFilePath, buf.Bytes(), 0600)
	check(err)
}

func recreateSection(template *CredentialsFileTemplate, profile string, cfg *ini.File) {
	zap.S().Debugf("Deleting profile [%s] in credentials file", profile)
	cfg.DeleteSection(profile)
	sec, err := cfg.NewSection(profile)
	check(err)
	zap.S().Debugf("Reflecting profile [%s] in credentials file", profile)
	err = sec.ReflectFrom(template)
	check(err)
}

// isFileOrFolderExisting
// Checks either or not a target file is existing.
// Returns true if the target exists, otherwise false.
func isFileOrFolderExisting(target string) bool {
	if _, err := os.Stat(target); err == nil {
		return true
	} else if os.IsNotExist(err) {
		return false
	} else {
		zap.S().Panicf("Could not determine if file or folder %s exists or not. Exiting.", target)
		return false
	}
}

func ReadClientInformation(file string) (ClientInformation, error) {
	if isFileOrFolderExisting(file) {
		clientInformation := ClientInformation{}
		content, err := os.ReadFile(file)
		if err != nil {
			return ClientInformation{}, err
		}
		err = json.Unmarshal(content, &clientInformation)
		if err != nil {
			return ClientInformation{}, err
		}
		return clientInformation, nil
	}
	return ClientInformation{}, errors.New("no ClientInformation exist")
}

func WriteStructToFile(payload interface{}, dest string) {
	file, err := json.MarshalIndent(payload, "", " ")
	check(err)
	err = writeFileAtomic(dest, file, 0600)
	check(err)
}

func writeFileAtomic(dest string, data []byte, perm os.FileMode) error {
	targetDir := filepath.Dir(dest)
	if !isFileOrFolderExisting(targetDir) {
		if err := os.MkdirAll(targetDir, 0700); err != nil {
			return err
		}
	}
	tmpFile, err := os.CreateTemp(targetDir, ".go-aws-sso-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func check(err error) {
	if err != nil {
		zap.S().Fatalf("Something went wrong: %q", err)
	}
}
