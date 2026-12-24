package internal

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go/aws/awserr"
	"github.com/aws/aws-sdk-go/service/sso"
	"github.com/aws/aws-sdk-go/service/sso/ssoiface"
	"github.com/aws/aws-sdk-go/service/ssooidc/ssooidciface"
	. "github.com/theurichde/go-aws-sso/pkg/sso"
	"github.com/urfave/cli/v2"
	"go.uber.org/zap"
)

type LastUsageInformation struct {
	AccountId   string `json:"account_id"`
	AccountName string `json:"account_name"`
	Role        string `json:"role"`
	StartURL    string `json:"start_url,omitempty"`
	Region      string `json:"region,omitempty"`
}

func RefreshCredentials(oidcClient ssooidciface.SSOOIDCAPI, ssoClient ssoiface.SSOAPI, context *cli.Context) {
	LoadRuntimeConfig(context.Bool("headless"))
	portal := PortalContext{
		Name:     context.String("portal"),
		StartURL: context.String("start-url"),
		Region:   context.String("region"),
	}
	RefreshCredentialsForPortal(
		oidcClient,
		ssoClient,
		Time{},
		portal,
		context.String("profile"),
		context.String("config-path"),
		context.Bool("persist"),
		Prompter{},
	)
}

// RefreshCredentialsForPortal refreshes credentials for the resolved portal using
// portal-scoped last-usage state (falling back to the legacy last-usage file when absent).
func RefreshCredentialsForPortal(oidcClient ssooidciface.SSOOIDCAPI, ssoClient ssoiface.SSOAPI, timer Timer, portal PortalContext, profile, configPath string, persist bool, prompter Prompt) {
	check(RefreshCredentialsForPortalWithOptions(oidcClient, ssoClient, timer, portal, profile, configPath, persist, true, prompter))
}

// RefreshCredentialsForPortalWithOptions refreshes credentials for the resolved portal.
// When last-usage is missing and interactive is false, it returns an error instead of prompting.
func RefreshCredentialsForPortalWithOptions(oidcClient ssooidciface.SSOOIDCAPI, ssoClient ssoiface.SSOAPI, timer Timer, portal PortalContext, profile, configPath string, persist bool, interactive bool, prompter Prompt) error {
	if timer == nil {
		timer = Time{}
	}
	clientInformation := ProcessClientInformationForPortal(oidcClient, timer, portal.StartURL, portal.Region, configPath)
	if clientInformation == nil {
		check(errors.New("failed to obtain client information"))
	}

	zap.S().Infof("Using Start URL %s", clientInformation.StartUrl)

	var accountId string
	var roleName string

	lui, err := readUsageInformationForPortal(portal, configPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			check(err)
		}
		if !interactive {
			display := portal.Name
			if display == "" {
				display = portal.StartURL
			}
			return fmt.Errorf("no saved last-usage found for portal %s; run `go-aws-sso refresh` interactively or use `go-aws-sso assume`", display)
		}
		zap.S().Info("Nothing to refresh yet")
		accountInfo, awsErr := RetrieveAccountInfo(*clientInformation, ssoClient, prompter)
		if awsErr != nil {
			if awsErr.StatusCode() == 401 { // unauthorized
				clientInformation, accountInfo = retryAccountInfoWithNewPortalCreds(oidcClient, ssoClient, timer, portal, configPath, prompter)
			} else {
				check(awsErr)
			}
		}
		roleInfo, roleErr := RetrieveRoleInfo(accountInfo, *clientInformation, ssoClient, prompter)
		check(roleErr)
		roleName = *roleInfo.RoleName
		accountId = *accountInfo.AccountId
		SaveUsageInformationForPortal(portal, configPath, accountId, *accountInfo.AccountName, roleName)
	} else {
		accountId = lui.AccountId
		roleName = lui.Role
		zap.S().Infof("Attempting to refresh credentials for account [%s] with role [%s]", accountId, roleName)
	}

	rci := &sso.GetRoleCredentialsInput{AccountId: &accountId, RoleName: &roleName, AccessToken: &clientInformation.AccessToken}
	roleCredentials, err := ssoClient.GetRoleCredentials(rci)
	if err != nil {
		var awsErr awserr.RequestFailure
		if errors.As(err, &awsErr) && awsErr.StatusCode() == 401 { // unauthorized
			clientInformation = renewPortalClientCreds(oidcClient, timer, portal, configPath)
			rci.AccessToken = &clientInformation.AccessToken
			roleCredentials, err = ssoClient.GetRoleCredentials(rci)
		}
		check(err)
	}

	_ = persist
	template := ProcessPersistedCredentialsTemplate(roleCredentials, portal.Region)
	WriteAWSCredentialsFile(&template, profile)

	zap.S().Infof("Successful retrieved credentials for account: %s", accountId)
	zap.S().Infof("Assumed role: %s", roleName)
	zap.S().Infof("Credentials expire at: %s\n", time.Unix(*roleCredentials.RoleCredentials.Expiration/1000, 0))
	return nil
}

func renewPortalClientCreds(oidcClient ssooidciface.SSOOIDCAPI, timer Timer, portal PortalContext, configPath string) *ClientInformation {
	err := RemovePortalTokenCache(portal.StartURL, portal.Region, configPath)
	check(err)
	clientInformation := ProcessClientInformationForPortal(oidcClient, timer, portal.StartURL, portal.Region, configPath)
	if clientInformation == nil {
		check(errors.New("failed to obtain client information after re-authentication"))
	}
	return clientInformation
}

func retryAccountInfoWithNewPortalCreds(oidcClient ssooidciface.SSOOIDCAPI, ssoClient ssoiface.SSOAPI, timer Timer, portal PortalContext, configPath string, prompter Prompt) (*ClientInformation, *sso.AccountInfo) {
	clientInformation := renewPortalClientCreds(oidcClient, timer, portal, configPath)
	accountInfo, awsErr := RetrieveAccountInfo(*clientInformation, ssoClient, prompter)
	check(awsErr)
	return clientInformation, accountInfo
}

// SaveUsageInformationForPortal persists the last selected account and role in the portal's isolated cache.
func SaveUsageInformationForPortal(portal PortalContext, configPath string, accountId, accountName, role string) {
	_ = configPath
	target := PortalCacheFileDestination(portal.StartURL, portal.Region, "last-usage")
	usageInformation := LastUsageInformation{
		AccountId:   accountId,
		AccountName: accountName,
		Role:        role,
		StartURL:    strings.TrimSpace(portal.StartURL),
		Region:      strings.TrimSpace(portal.Region),
	}
	WriteStructToFile(usageInformation, target)
}

func SaveUsageInformation(accountInfo *sso.AccountInfo, roleInfo *sso.RoleInfo, startUrl string, configPath string) {
	target := ClientInfoFileDestination(startUrl, configPath, "last-usage")
	usageInformation := LastUsageInformation{
		AccountId:   *accountInfo.AccountId,
		AccountName: *accountInfo.AccountName,
		Role:        *roleInfo.RoleName,
	}
	WriteStructToFile(usageInformation, target)
}

func readUsageInformationForPortal(portal PortalContext, configPath string) (*LastUsageInformation, error) {
	primaryPath := PortalCacheFileDestination(portal.StartURL, portal.Region, "last-usage")
	lui, err := readUsageInformationFile(primaryPath)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		return lui, err
	}
	legacyPath := ClientInfoFileDestination(portal.StartURL, configPath, "last-usage")
	if legacyPath == primaryPath {
		return nil, err
	}
	legacyUsage, legacyErr := readUsageInformationFile(legacyPath)
	if legacyErr != nil {
		return nil, legacyErr
	}
	if !legacyUsageMatchesPortal(legacyUsage, portal, configPath) {
		return nil, os.ErrNotExist
	}
	return legacyUsage, nil
}

func legacyUsageMatchesPortal(usage *LastUsageInformation, portal PortalContext, configPath string) bool {
	expStart := strings.TrimSpace(portal.StartURL)
	expRegion := strings.TrimSpace(portal.Region)
	gotStart := strings.TrimSpace(usage.StartURL)
	gotRegion := strings.TrimSpace(usage.Region)

	if gotStart != "" || gotRegion != "" {
		if gotStart != "" && gotStart != expStart {
			zap.S().Debugf("Skipping legacy last-usage for portal %s (region=%s): start_url mismatch (%q)", expStart, expRegion, gotStart)
			return false
		}
		if gotRegion != "" && expRegion != "" && gotRegion != expRegion {
			zap.S().Debugf("Skipping legacy last-usage for portal %s (region=%s): region mismatch (%q)", expStart, expRegion, gotRegion)
			return false
		}
		if gotStart == expStart {
			return true
		}
	}

	legacyTokenPath := ClientInfoFileDestination(portal.StartURL, configPath, "access-token")
	info, status, readErr := ReadCachedClientInformation(legacyTokenPath, expStart, expRegion)
	if (status != CacheStatusValid && status != CacheStatusExpired) || info == nil || strings.TrimSpace(info.StartUrl) == "" {
		zap.S().Debugf("Skipping legacy last-usage for portal %s (region=%s): legacy access-token %s status=%s err=%v", expStart, expRegion, legacyTokenPath, status, readErr)
		return false
	}
	return true
}

func readUsageInformationFile(path string) (*LastUsageInformation, error) {
	bytes, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lui := new(LastUsageInformation)
	if err := json.Unmarshal(bytes, lui); err != nil {
		return nil, fmt.Errorf("parse last-usage %q: %w", path, err)
	}
	return lui, nil
}
