package internal

import (
	"encoding/json"
	"os"
	"time"

	"github.com/aws/aws-sdk-go/service/sso"
	"github.com/aws/aws-sdk-go/service/sso/ssoiface"
	"github.com/aws/aws-sdk-go/service/ssooidc/ssooidciface"
	. "github.com/theurichde/go-aws-sso/pkg/sso"
	"github.com/urfave/cli/v2"
	"go.uber.org/zap"
)

// AssumeDirectly
// Directly assumes into a certain account and role, bypassing the prompt and interactive selection.
func AssumeDirectly(oidcClient ssooidciface.SSOOIDCAPI, ssoClient ssoiface.SSOAPI, context *cli.Context) {
	LoadRuntimeConfig(context.Bool("headless"))
	portal := PortalContext{
		Name:     context.String("portal"),
		StartURL: context.String("start-url"),
		Region:   context.String("region"),
	}
	AssumeDirectlyForPortal(
		oidcClient,
		ssoClient,
		Time{},
		portal,
		context.String("account-id"),
		context.String("role-name"),
		context.String("profile"),
		context.String("config-path"),
		context.Bool("persist"),
		context.Bool("quiet"),
	)
}

// AssumeDirectlyForPortal directly assumes into the given account and role for the resolved portal.
// In credential_process mode, portal identity (--start-url and --region) is always pinned so later
// portal renames or configuration edits cannot silently redirect credential renewal.
func AssumeDirectlyForPortal(oidcClient ssooidciface.SSOOIDCAPI, ssoClient ssoiface.SSOAPI, timer Timer, portal PortalContext, accountId, roleName, profile, configPath string, persist, quiet bool) {
	clientInformation := ProcessClientInformationForPortal(oidcClient, timer, portal.StartURL, portal.Region, configPath)
	rci := &sso.GetRoleCredentialsInput{AccountId: &accountId, RoleName: &roleName, AccessToken: &clientInformation.AccessToken}
	roleCredentials, err := ssoClient.GetRoleCredentials(rci)
	check(err)

	if persist {
		template := ProcessPersistedCredentialsTemplate(roleCredentials, portal.Region)
		WriteAWSCredentialsFile(&template, profile)

		if !quiet {
			zap.S().Infof("Successful retrieved credentials for account: %s", accountId)
			zap.S().Infof("Assumed role: %s", roleName)
			zap.S().Infof("Credentials expire at: %s\n", time.Unix(*roleCredentials.RoleCredentials.Expiration/1000, 0))
		}
		return
	}

	command := ProcessCredentialProcessTemplateWithPortal(profile, roleName, accountId, configPath, portal.Name, portal.StartURL, portal.Region, true)
	template := CredentialsFileTemplate{
		CredentialProcess: command,
		Region:            portal.Region,
	}
	WriteAWSCredentialsFile(&template, profile)

	// The credential_process output is meant for the AWS SDK/CLI, which reads it from a pipe.
	// Don't dump raw credentials when a user runs the command in a terminal.
	if stdoutIsTerminal() {
		if !quiet {
			zap.S().Infof("Successful retrieved credentials for account: %s", accountId)
			zap.S().Infof("Assumed role: %s", roleName)
			zap.S().Infof("Configured credential_process for profile: %s", profile)
		}
		return
	}

	creds := CredentialProcessOutput{
		Version:         1,
		AccessKeyId:     *roleCredentials.RoleCredentials.AccessKeyId,
		Expiration:      time.Unix(*roleCredentials.RoleCredentials.Expiration/1000, 0).Format(time.RFC3339),
		SecretAccessKey: *roleCredentials.RoleCredentials.SecretAccessKey,
		SessionToken:    *roleCredentials.RoleCredentials.SessionToken,
	}
	bytes, err := json.Marshal(creds)
	check(err)
	_, err = os.Stdout.Write(bytes)
	check(err)
}

// stdoutIsTerminal reports whether stdout is attached to a terminal rather than a pipe or file.
var stdoutIsTerminal = func() bool {
	info, err := os.Stdout.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

type CredentialProcessOutput struct {
	Version         int    `json:"Version"`
	AccessKeyId     string `json:"AccessKeyId"`
	Expiration      string `json:"Expiration"`
	SecretAccessKey string `json:"SecretAccessKey"`
	SessionToken    string `json:"SessionToken"`
}
