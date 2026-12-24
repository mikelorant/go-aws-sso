package sso

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/awserr"
	"github.com/aws/aws-sdk-go/aws/credentials"
	"github.com/aws/aws-sdk-go/aws/session"
	"github.com/aws/aws-sdk-go/service/sso"
	"github.com/aws/aws-sdk-go/service/sso/ssoiface"
	"github.com/aws/aws-sdk-go/service/ssooidc"
	"github.com/aws/aws-sdk-go/service/ssooidc/ssooidciface"
	"go.uber.org/zap"
)

const grantType = "urn:ietf:params:oauth:grant-type:device_code"
const clientType = "public"
const clientName = "go-aws-sso"
const lockedAuthFlowMsg = "There is already an authorization flow running. If you think that is wrong, try using --force"
const authLockStaleAfter = 3 * time.Minute
const tokenSafetyBuffer = 5 * time.Minute
const defaultTokenDuration = 8 * time.Hour

// CacheStatus classifies the outcome of reading a cached SSO authentication file.
type CacheStatus string

const (
	CacheStatusValid            CacheStatus = "valid"
	CacheStatusMissing          CacheStatus = "missing"
	CacheStatusUnreadable       CacheStatus = "unreadable"
	CacheStatusInvalid          CacheStatus = "invalid"
	CacheStatusIdentityMismatch CacheStatus = "identity-mismatch"
	CacheStatusExpired          CacheStatus = "expired"
)

var AwsRegions = []string{
	"us-east-2",
	"us-east-1",
	"us-west-1",
	"us-west-2",
	"af-south-1",
	"ap-east-1",
	"ap-south-1",
	"ap-northeast-3",
	"ap-northeast-2",
	"ap-southeast-1",
	"ap-southeast-2",
	"ap-northeast-1",
	"ca-central-1",
	"eu-central-1",
	"eu-west-1",
	"eu-west-2",
	"eu-south-1",
	"eu-west-3",
	"eu-north-1",
	"me-south-1",
	"sa-east-1",
	"us-gov-east-1",
	"us-gov-west-1",
	"cn-north-1",
	"cn-northwest-1",
}

type ClientInformation struct {
	AccessTokenExpiresAt    time.Time
	AccessToken             string
	ClientId                string
	ClientSecret            string
	ClientSecretExpiresAt   string
	DeviceCode              string
	VerificationUriComplete string
	StartUrl                string
	Region                  string `json:"region,omitempty"`
}

type Timer interface {
	Now() time.Time
}

type Time struct {
}

func (i Time) Now() time.Time {
	return time.Now()
}

func InitClients(region string) (ssooidciface.SSOOIDCAPI, ssoiface.SSOAPI) {
	sess := session.Must(session.NewSession(&aws.Config{
		Region:      aws.String(region),
		Credentials: credentials.AnonymousCredentials},
	))

	oidcClient := ssooidc.New(sess, aws.NewConfig().WithRegion(region))
	ssoClient := sso.New(sess, aws.NewConfig().WithRegion(region))

	return oidcClient, ssoClient
}

// PortalCacheKey computes a stable SHA-256 hex key over an unambiguous encoding
// of the portal start URL and region.
func PortalCacheKey(startURL, region string) string {
	encoded, err := json.Marshal([]string{strings.TrimSpace(startURL), strings.TrimSpace(region)})
	if err != nil {
		// Marshalling a []string cannot fail.
		panic(err)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// PortalCacheFileDestination returns the isolated cache file path for a portal and cache kind.
func PortalCacheFileDestination(startURL, region, kind string) string {
	hash := PortalCacheKey(startURL, region)
	kind = strings.TrimSpace(kind)
	filename := fmt.Sprintf("go-aws-sso-%s.json", hash)
	if kind != "" && kind != "access-token" {
		filename = fmt.Sprintf("go-aws-sso-%s-%s.json", kind, hash)
	}
	homeDir, _ := os.UserHomeDir()
	return filepath.Join(homeDir, ".aws", "sso", "cache", filename)
}

// ClientInfoFileDestination defaults to access-token and adds the portal hostname for custom configs.
func ClientInfoFileDestination(startUrl string, configPath string, name string) string {
	if name == "" {
		name = "access-token"
	}
	if configPath != "" && startUrl != "" {
		portalName := startUrl
		if portal, err := url.Parse(startUrl); err == nil && portal.Hostname() != "" {
			portalName = strings.ToLower(portal.Hostname())
		}
		name += fmt.Sprintf("-%s", url.QueryEscape(portalName))
	}
	homeDir, _ := os.UserHomeDir()
	return fmt.Sprintf("%s/.aws/sso/cache/%s.json", homeDir, name)
}

func legacyCacheCandidates(startURL, configPath string) []string {
	primaryLegacy := ClientInfoFileDestination(startURL, configPath, "access-token")
	defaultLegacy := ClientInfoFileDestination(startURL, "", "access-token")
	if primaryLegacy == defaultLegacy {
		return []string{primaryLegacy}
	}
	return []string{primaryLegacy, defaultLegacy}
}

// ReadCachedClientInformation reads and validates a cached ClientInformation file
// against the expected portal identity without initiating authentication.
func ReadCachedClientInformation(path, expectedStartURL, expectedRegion string) (*ClientInformation, CacheStatus, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, CacheStatusMissing, err
		}
		return nil, CacheStatusUnreadable, err
	}

	var info ClientInformation
	if err := json.Unmarshal(content, &info); err != nil {
		return nil, CacheStatusInvalid, err
	}

	expStart := strings.TrimSpace(expectedStartURL)
	expRegion := strings.TrimSpace(expectedRegion)
	gotStart := strings.TrimSpace(info.StartUrl)
	gotRegion := strings.TrimSpace(info.Region)

	if expStart != "" && gotStart != expStart {
		return &info, CacheStatusIdentityMismatch, fmt.Errorf("cached start URL %q does not match expected %q", gotStart, expStart)
	}
	if expRegion != "" && gotRegion != "" && gotRegion != expRegion {
		return &info, CacheStatusIdentityMismatch, fmt.Errorf("cached region %q does not match expected %q", gotRegion, expRegion)
	}
	if info.isExpired() {
		return &info, CacheStatusExpired, errors.New("cached access token expired")
	}
	return &info, CacheStatusValid, nil
}

// ReadClientInformationWithFallback checks the portal-isolated cache path first.
// When missing, it checks legacy cache locations and reuses one only if its identity
// matches (StartUrl matches and Region is empty or matches) and it is valid.
func ReadClientInformationWithFallback(startURL, region, configPath string) (*ClientInformation, string, CacheStatus, error) {
	primaryPath := PortalCacheFileDestination(startURL, region, "access-token")
	info, status, err := ReadCachedClientInformation(primaryPath, startURL, region)
	if status != CacheStatusMissing {
		return info, primaryPath, status, err
	}

	for _, candidate := range legacyCacheCandidates(startURL, configPath) {
		if candidate == primaryPath {
			continue
		}
		legacyInfo, legacyStatus, legacyErr := ReadCachedClientInformation(candidate, startURL, region)
		if legacyStatus == CacheStatusMissing {
			continue
		}
		if legacyStatus == CacheStatusValid && strings.TrimSpace(legacyInfo.StartUrl) != "" {
			zap.S().Debugf("Reusing legacy authentication cache %s for portal %s (region=%s)", candidate, startURL, region)
			return legacyInfo, candidate, CacheStatusValid, nil
		}
		if legacyErr != nil {
			zap.S().Debugf("Skipping legacy cache %s for portal %s (region=%s, status=%s): %v", candidate, startURL, region, legacyStatus, legacyErr)
		}
	}

	return nil, primaryPath, CacheStatusMissing, err
}

// CacheAuthStatus returns the portal's cached authentication state without initiating auth.
func CacheAuthStatus(startURL, region, configPath string) string {
	_, _, status, _ := ReadClientInformationWithFallback(startURL, region, configPath)
	switch status {
	case CacheStatusValid:
		return "Authenticated"
	case CacheStatusExpired:
		return "Expired"
	default:
		return "Not authenticated"
	}
}

// RemovePortalTokenCache removes only the resolved portal's token cache file(s).
func RemovePortalTokenCache(startURL, region, configPath string) error {
	primaryPath := PortalCacheFileDestination(startURL, region, "access-token")
	if err := os.Remove(primaryPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	trimmedStart := strings.TrimSpace(startURL)
	for _, candidate := range legacyCacheCandidates(startURL, configPath) {
		if candidate == primaryPath {
			continue
		}
		info, status, _ := ReadCachedClientInformation(candidate, startURL, region)
		if info != nil && trimmedStart != "" &&
			strings.TrimSpace(info.StartUrl) == trimmedStart &&
			(status == CacheStatusValid || status == CacheStatusExpired) {
			if err := os.Remove(candidate); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

func (ati ClientInformation) isExpired() bool {
	if ati.AccessTokenExpiresAt.Before(time.Now()) {
		return true
	}
	return false
}

// ProcessClientInformation tries to read available ClientInformation.
// If no ClientInformation is available, it creates new ones and writes this information to disk.
// If the start url is overridden and differs from the previous one, a new Client is registered for the given start url.
// When the ClientInformation.AccessToken is expired, it starts retrieving a new AccessToken.
func ProcessClientInformation(oidcClient ssooidciface.SSOOIDCAPI, startUrl string, configPath string) ClientInformation {
	info := ProcessClientInformationForPortal(oidcClient, Time{}, startUrl, "", configPath)
	if info == nil {
		return ClientInformation{}
	}
	return *info
}

// ProcessClientInformationForPortal resolves, validates, and refreshes authentication
// state for the specified portal using isolated caching and portal-scoped locking.
func ProcessClientInformationForPortal(oidcClient ssooidciface.SSOOIDCAPI, timer Timer, startURL, region, configPath string) *ClientInformation {
	info, err := processClientInformationForPortal(oidcClient, timer, startURL, region, configPath)
	if err != nil {
		zap.S().Fatal(err)
	}
	return info
}

func logCacheDiagnostic(status CacheStatus, startURL, region, cachePath string, err error) {
	switch status {
	case CacheStatusMissing:
		zap.S().Debugf("Cache file missing for portal %s (region=%s): %s", startURL, region, cachePath)
	case CacheStatusUnreadable:
		zap.S().Warnf("Cache file unreadable for portal %s (region=%s) at %s: %v", startURL, region, cachePath, err)
	case CacheStatusInvalid:
		zap.S().Warnf("Invalid cached authentication for portal %s (region=%s) at %s; re-registering: %v", startURL, region, cachePath, err)
	case CacheStatusIdentityMismatch:
		zap.S().Warnf("Portal identity mismatch in cache %s for portal %s (region=%s): %v", cachePath, startURL, region, err)
	case CacheStatusExpired:
		zap.S().Infof("Access token expired for portal %s (region=%s) at %s", startURL, region, cachePath)
	case CacheStatusValid:
		zap.S().Debugf("Authentication reused for portal %s (region=%s) from %s", startURL, region, cachePath)
	}
}

func processClientInformationForPortal(oidcClient ssooidciface.SSOOIDCAPI, timer Timer, startURL, region, configPath string) (*ClientInformation, error) {
	if timer == nil {
		timer = Time{}
	}
	trimmedStart := strings.TrimSpace(startURL)
	trimmedRegion := strings.TrimSpace(region)
	primaryCachePath := PortalCacheFileDestination(trimmedStart, trimmedRegion, "access-token")

	clientInfo, cachePath, status, readErr := ReadClientInformationWithFallback(trimmedStart, trimmedRegion, configPath)
	logCacheDiagnostic(status, trimmedStart, trimmedRegion, cachePath, readErr)
	if status == CacheStatusValid && clientInfo != nil {
		return clientInfo, nil
	}

	lockPath := PortalLockFilePath(trimmedStart, trimmedRegion)
	lockOwner, err := acquireLockFile(lockPath, timer.Now())
	if err != nil {
		return nil, err
	}
	defer releaseLockFile(lockPath, lockOwner)

	// Re-check cache after acquiring the portal lock in case another process completed auth.
	clientInfo, cachePath, status, readErr = ReadClientInformationWithFallback(trimmedStart, trimmedRegion, configPath)
	if status == CacheStatusValid && clientInfo != nil {
		logCacheDiagnostic(status, trimmedStart, trimmedRegion, cachePath, readErr)
		return clientInfo, nil
	}

	if status == CacheStatusExpired && clientInfo != nil {
		zap.S().Infof("Access token expired for portal %s (region=%s); starting token renewal", trimmedStart, trimmedRegion)
		renewed, err := handleOutdatedAccessToken(*clientInfo, oidcClient, timer, trimmedStart, trimmedRegion)
		if err != nil {
			return nil, err
		}
		return renewed, nil
	}

	zap.S().Infof("Authentication required for portal %s (region=%s)", trimmedStart, trimmedRegion)
	registered, err := registerClient(oidcClient, trimmedStart)
	if err != nil {
		return nil, err
	}
	registered.Region = trimmedRegion
	authed, err := retrieveToken(oidcClient, timer, registered)
	if err != nil {
		return nil, err
	}
	authed.Region = trimmedRegion
	WriteStructToFile(authed, primaryCachePath)
	return authed, nil
}

func handleOutdatedAccessToken(clientInformation ClientInformation, oidcClient ssooidciface.SSOOIDCAPI, timer Timer, startURL, region string) (*ClientInformation, error) {
	registerClientOutput := ssooidc.RegisterClientOutput{
		ClientId:     &clientInformation.ClientId,
		ClientSecret: &clientInformation.ClientSecret,
	}
	sdao, err := startDeviceAuthorization(oidcClient, &registerClientOutput, startURL)
	if err != nil {
		return nil, err
	}
	clientInformation.DeviceCode = *sdao.DeviceCode
	clientInfoPointer, err := retrieveToken(oidcClient, timer, &clientInformation)
	if err != nil {
		return nil, err
	}
	clientInfoPointer.Region = strings.TrimSpace(region)
	WriteStructToFile(clientInfoPointer, PortalCacheFileDestination(startURL, region, "access-token"))
	return clientInfoPointer, nil
}

func generateCreateTokenInput(clientInformation *ClientInformation) ssooidc.CreateTokenInput {
	return ssooidc.CreateTokenInput{
		ClientId:     &clientInformation.ClientId,
		ClientSecret: &clientInformation.ClientSecret,
		DeviceCode:   &clientInformation.DeviceCode,
		GrantType:    aws.String(grantType),
	}
}

func registerClient(oidc ssooidciface.SSOOIDCAPI, startUrl string) (*ClientInformation, error) {
	rci := ssooidc.RegisterClientInput{ClientName: aws.String(clientName), ClientType: aws.String(clientType)}
	rco, err := oidc.RegisterClient(&rci)
	if err != nil {
		return nil, err
	}

	sdao, err := startDeviceAuthorization(oidc, rco, startUrl)
	if err != nil {
		return nil, err
	}

	return &ClientInformation{
		ClientId:                *rco.ClientId,
		ClientSecret:            *rco.ClientSecret,
		ClientSecretExpiresAt:   strconv.FormatInt(*rco.ClientSecretExpiresAt, 10),
		DeviceCode:              *sdao.DeviceCode,
		VerificationUriComplete: *sdao.VerificationUriComplete,
		StartUrl:                startUrl,
	}, nil
}

func startDeviceAuthorization(oidc ssooidciface.SSOOIDCAPI, rco *ssooidc.RegisterClientOutput, startUrl string) (ssooidc.StartDeviceAuthorizationOutput, error) {
	sdao, err := oidc.StartDeviceAuthorization(&ssooidc.StartDeviceAuthorizationInput{ClientId: rco.ClientId, ClientSecret: rco.ClientSecret, StartUrl: &startUrl})
	if err != nil {
		return ssooidc.StartDeviceAuthorizationOutput{}, err
	}
	zap.S().Warnf("Please verify your client request: %s", *sdao.VerificationUriComplete)

	if !Config.Headless {
		openUrlInBrowser(*sdao.VerificationUriComplete)
	}

	return *sdao, nil
}

func openUrlInBrowser(url string) {
	if err := OpenURLInBrowser(url); err != nil {
		zap.S().Error(err)
	}
}

// OpenURLInBrowser opens the provided URL using BROWSER if set, or the OS default handler.
// Returned errors intentionally omit the URL so callers can log them safely even for federated signin URLs.
func OpenURLInBrowser(url string) error {
	if env, ok := os.LookupEnv("BROWSER"); ok && strings.TrimSpace(env) != "" {
		zap.S().Debugf("using BROWSER environment variable: %s", env)
		if err := exec.Command(env, url).Start(); err != nil {
			return fmt.Errorf("error while opening browser: %w", err)
		}
		return nil
	}

	var err error
	osName := determineOsName()
	switch osName {
	case "linux":
		err = exec.Command("xdg-open", url).Start()
	case "windows":
		err = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		err = exec.Command("open", url).Start()
	case "wsl":
		err = exec.Command("wslview", url).Start()
	default:
		err = errors.New("could not open URL - unsupported platform. Please open the URL manually or use the BROWSER environment variable to point to your browser")
	}
	return err
}

func determineOsName() string {
	if isWindowsSubsystemForLinuxOS() {
		return "wsl"
	}
	return runtime.GOOS
}

// isWindowsSubsystemForLinuxOS determines if the program is running on WSL
// Returns true if the OS is running in WSL, false if not.
// see https://github.com/microsoft/WSL/issues/423#issuecomment-844418910
func isWindowsSubsystemForLinuxOS() bool {
	bytes, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err == nil {
		osInfo := strings.ToLower(string(bytes))
		return strings.Contains(osInfo, "wsl")
	}
	return false
}

func tokenExpiry(now time.Time, expiresIn *int64) time.Time {
	duration := defaultTokenDuration
	if expiresIn != nil && *expiresIn > 0 {
		duration = time.Duration(*expiresIn) * time.Second
	}
	expiresAt := now.Add(duration - tokenSafetyBuffer)
	if expiresAt.Before(now) {
		return now
	}
	return expiresAt
}

func retrieveToken(client ssooidciface.SSOOIDCAPI, timer Timer, info *ClientInformation) (*ClientInformation, error) {
	input := generateCreateTokenInput(info)
	for {
		cto, err := client.CreateToken(&input)
		if err != nil {
			var awsErr awserr.Error
			if errors.As(err, &awsErr) && awsErr.Code() == "AuthorizationPendingException" {
				zap.S().Infof("Still waiting for authorization...")
				time.Sleep(3 * time.Second)
				continue
			}
			return nil, err
		}
		if cto == nil || cto.AccessToken == nil {
			return nil, errors.New("CreateToken returned an empty access token")
		}
		info.AccessToken = *cto.AccessToken
		info.AccessTokenExpiresAt = tokenExpiry(timer.Now(), cto.ExpiresIn)
		return info, nil
	}
}

type lockfile struct {
	LockTime time.Time `json:"lockTime"`
	PID      int       `json:"pid,omitempty"`
	Owner    string    `json:"owner,omitempty"`
}

func newLockOwnerToken() (string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d-%s", os.Getpid(), hex.EncodeToString(nonce[:])), nil
}

// PortalLockFilePath returns the portal-scoped temporary lock file path.
func PortalLockFilePath(startURL, region string) string {
	return filepath.Join(os.TempDir(), fmt.Sprintf("go-aws-sso-%s.lock", PortalCacheKey(startURL, region)))
}

func releaseLockFile(lockPath, owner string) {
	if lockPath == "" || owner == "" {
		return
	}
	lockBytes, err := os.ReadFile(lockPath)
	if err != nil {
		return
	}
	var lf lockfile
	if err := json.Unmarshal(lockBytes, &lf); err != nil {
		return
	}
	if lf.Owner != owner {
		return
	}
	_ = os.Remove(lockPath)
}

func acquireLockFile(lockPath string, now time.Time) (string, error) {
	owner, err := newLockOwnerToken()
	if err != nil {
		return "", err
	}
	const maxAttempts = 3
	for attempt := 0; attempt < maxAttempts; attempt++ {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			lf := lockfile{LockTime: now, PID: os.Getpid(), Owner: owner}
			lockBytes, marshalErr := json.Marshal(lf)
			if marshalErr != nil {
				_ = f.Close()
				_ = os.Remove(lockPath)
				return "", marshalErr
			}
			if _, writeErr := f.Write(lockBytes); writeErr != nil {
				_ = f.Close()
				_ = os.Remove(lockPath)
				return "", writeErr
			}
			if syncErr := f.Sync(); syncErr != nil {
				_ = f.Close()
				_ = os.Remove(lockPath)
				return "", syncErr
			}
			if closeErr := f.Close(); closeErr != nil {
				_ = os.Remove(lockPath)
				return "", closeErr
			}
			return owner, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return "", err
		}
		stale, checkErr := isLockFileStale(lockPath, now)
		if errors.Is(checkErr, os.ErrNotExist) {
			continue
		}
		if checkErr != nil {
			return "", checkErr
		}
		if !stale {
			return "", errors.New(lockedAuthFlowMsg)
		}
		zap.S().Warnf("Removing stale authorization lock file: %s", lockPath)
		if rmErr := os.Remove(lockPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return "", rmErr
		}
	}
	return "", errors.New(lockedAuthFlowMsg)
}

func isLockFileStale(lockPath string, now time.Time) (bool, error) {
	lockBytes, err := os.ReadFile(lockPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, err
		}
		zap.S().Errorf("Something went wrong while reading the temporary lock file %s: %v", lockPath, err)
		return false, err
	}
	var lf lockfile
	if err := json.Unmarshal(lockBytes, &lf); err == nil && !lf.LockTime.IsZero() {
		return !now.Before(lf.LockTime.Add(authLockStaleAfter)), nil
	}
	// If the file is empty or corrupt, fall back to its modification time so a
	// newly created lock file being populated by another process is not removed.
	fi, statErr := os.Stat(lockPath)
	if statErr != nil {
		return false, statErr
	}
	return !now.Before(fi.ModTime().Add(authLockStaleAfter)), nil
}
