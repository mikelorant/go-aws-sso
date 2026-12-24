package sso

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go/aws/awserr"
	"github.com/aws/aws-sdk-go/service/ssooidc"
	"github.com/aws/aws-sdk-go/service/ssooidc/ssooidciface"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

type MockSSOOIDCClient struct {
	ssooidciface.SSOOIDCAPI
	CreateTokenOutput              ssooidc.CreateTokenOutput
	CreateTokenErr                 error
	RegisterClientOutput           ssooidc.RegisterClientOutput
	RegisterClientErr              error
	StartDeviceAuthorizationOutput ssooidc.StartDeviceAuthorizationOutput
	StartDeviceAuthorizationErr    error
}

func (m MockSSOOIDCClient) CreateToken(_ *ssooidc.CreateTokenInput) (*ssooidc.CreateTokenOutput, error) {
	if m.CreateTokenErr != nil {
		return nil, m.CreateTokenErr
	}
	return &m.CreateTokenOutput, nil
}

func (m MockSSOOIDCClient) StartDeviceAuthorization(_ *ssooidc.StartDeviceAuthorizationInput) (*ssooidc.StartDeviceAuthorizationOutput, error) {
	if m.StartDeviceAuthorizationErr != nil {
		return nil, m.StartDeviceAuthorizationErr
	}
	return &m.StartDeviceAuthorizationOutput, nil
}

func (m MockSSOOIDCClient) RegisterClient(*ssooidc.RegisterClientInput) (*ssooidc.RegisterClientOutput, error) {
	if m.RegisterClientErr != nil {
		return nil, m.RegisterClientErr
	}
	return &m.RegisterClientOutput, nil
}

type mockTime struct {
	Timer
	now time.Time
}

func (t mockTime) Now() time.Time {
	if !t.now.IsZero() {
		return t.now
	}
	return time.Date(2021, 01, 01, 00, 00, 00, 00, &time.Location{})
}

func withObservedZap(t *testing.T) *observer.ObservedLogs {
	t.Helper()
	core, logs := observer.New(zap.DebugLevel)
	logger := zap.New(core)
	restore := zap.ReplaceGlobals(logger)
	t.Cleanup(restore)
	return logs
}

func TestPortalCacheKey(t *testing.T) {
	k1 := PortalCacheKey("https://portal-a.awsapps.com/start", "ap-southeast-2")
	k2 := PortalCacheKey("https://portal-a.awsapps.com/start", "ap-southeast-2")
	k3 := PortalCacheKey("  https://portal-a.awsapps.com/start  ", "  ap-southeast-2  ")
	if k1 != k2 || k1 != k3 {
		t.Fatalf("expected deterministic trimmed key, got %q, %q, %q", k1, k2, k3)
	}
	if len(k1) != 64 {
		t.Fatalf("expected 64-char SHA-256 hex key, got len=%d (%q)", len(k1), k1)
	}

	kOtherRegion := PortalCacheKey("https://portal-a.awsapps.com/start", "us-east-1")
	if k1 == kOtherRegion {
		t.Fatalf("expected region sensitivity, both keys were %q", k1)
	}

	// Ensure unambiguous encoding prevents concatenation collisions.
	kCollisionA := PortalCacheKey("https://a", "bc")
	kCollisionB := PortalCacheKey("https://ab", "c")
	if kCollisionA == kCollisionB {
		t.Fatalf("expected no collision between (https://a, bc) and (https://ab, c), both were %q", kCollisionA)
	}
}

func TestPortalCacheFileDestination(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	startURL := "https://nine.awsapps.com/start"
	region := "ap-southeast-2"
	hash := PortalCacheKey(startURL, region)

	wantDefault := filepath.Join(home, ".aws", "sso", "cache", "go-aws-sso-"+hash+".json")
	if got := PortalCacheFileDestination(startURL, region, ""); got != wantDefault {
		t.Errorf("empty kind = %q, want %q", got, wantDefault)
	}
	if got := PortalCacheFileDestination(startURL, region, "access-token"); got != wantDefault {
		t.Errorf("access-token kind = %q, want %q", got, wantDefault)
	}

	wantLastUsage := filepath.Join(home, ".aws", "sso", "cache", "go-aws-sso-last-usage-"+hash+".json")
	if got := PortalCacheFileDestination(startURL, region, "last-usage"); got != wantLastUsage {
		t.Errorf("last-usage kind = %q, want %q", got, wantLastUsage)
	}
}

func TestReadCachedClientInformation(t *testing.T) {
	dir := t.TempDir()
	startURL := "https://portal-a.awsapps.com/start"
	region := "ap-southeast-2"

	t.Run("missing", func(t *testing.T) {
		info, status, err := ReadCachedClientInformation(filepath.Join(dir, "missing.json"), startURL, region)
		if status != CacheStatusMissing || err == nil || info != nil {
			t.Fatalf("got (%v, %s, %v), want (nil, %s, err)", info, status, err, CacheStatusMissing)
		}
	})

	t.Run("unreadable", func(t *testing.T) {
		dirPath := filepath.Join(dir, "as-dir")
		if err := os.Mkdir(dirPath, 0700); err != nil {
			t.Fatal(err)
		}
		info, status, err := ReadCachedClientInformation(dirPath, startURL, region)
		if status != CacheStatusUnreadable || err == nil || info != nil {
			t.Fatalf("got (%v, %s, %v), want (nil, %s, err)", info, status, err, CacheStatusUnreadable)
		}
	})

	t.Run("invalid json", func(t *testing.T) {
		badFile := filepath.Join(dir, "bad.json")
		if err := os.WriteFile(badFile, []byte("{not-json"), 0600); err != nil {
			t.Fatal(err)
		}
		info, status, err := ReadCachedClientInformation(badFile, startURL, region)
		if status != CacheStatusInvalid || err == nil || info != nil {
			t.Fatalf("got (%v, %s, %v), want (nil, %s, err)", info, status, err, CacheStatusInvalid)
		}
	})

	t.Run("start url mismatch", func(t *testing.T) {
		p := filepath.Join(dir, "mismatch-url.json")
		WriteStructToFile(&ClientInformation{
			StartUrl:             "https://other.awsapps.com/start",
			Region:               region,
			AccessToken:          "secret-token",
			AccessTokenExpiresAt: time.Now().Add(time.Hour),
		}, p)
		_, status, err := ReadCachedClientInformation(p, startURL, region)
		if status != CacheStatusIdentityMismatch || err == nil {
			t.Fatalf("got (%s, %v), want (%s, err)", status, err, CacheStatusIdentityMismatch)
		}
	})

	t.Run("region mismatch", func(t *testing.T) {
		p := filepath.Join(dir, "mismatch-region.json")
		WriteStructToFile(&ClientInformation{
			StartUrl:             startURL,
			Region:               "us-west-2",
			AccessToken:          "secret-token",
			AccessTokenExpiresAt: time.Now().Add(time.Hour),
		}, p)
		_, status, err := ReadCachedClientInformation(p, startURL, region)
		if status != CacheStatusIdentityMismatch || err == nil {
			t.Fatalf("got (%s, %v), want (%s, err)", status, err, CacheStatusIdentityMismatch)
		}
	})

	t.Run("expired", func(t *testing.T) {
		p := filepath.Join(dir, "expired.json")
		WriteStructToFile(&ClientInformation{
			StartUrl:             startURL,
			Region:               region,
			AccessToken:          "secret-token",
			AccessTokenExpiresAt: time.Now().Add(-time.Minute),
		}, p)
		info, status, err := ReadCachedClientInformation(p, startURL, region)
		if status != CacheStatusExpired || err == nil || info == nil {
			t.Fatalf("got (%v, %s, %v), want (info, %s, err)", info, status, err, CacheStatusExpired)
		}
	})

	t.Run("valid with matching region", func(t *testing.T) {
		p := filepath.Join(dir, "valid.json")
		WriteStructToFile(&ClientInformation{
			StartUrl:             startURL,
			Region:               region,
			AccessToken:          "secret-token",
			AccessTokenExpiresAt: time.Now().Add(time.Hour),
		}, p)
		info, status, err := ReadCachedClientInformation(p, startURL, region)
		if status != CacheStatusValid || err != nil || info == nil {
			t.Fatalf("got (%v, %s, %v), want (info, %s, nil)", info, status, err, CacheStatusValid)
		}
	})

	t.Run("valid legacy cache with empty region", func(t *testing.T) {
		p := filepath.Join(dir, "valid-legacy.json")
		WriteStructToFile(&ClientInformation{
			StartUrl:             startURL,
			AccessToken:          "secret-token",
			AccessTokenExpiresAt: time.Now().Add(time.Hour),
		}, p)
		info, status, err := ReadCachedClientInformation(p, startURL, region)
		if status != CacheStatusValid || err != nil || info == nil {
			t.Fatalf("got (%v, %s, %v), want (info, %s, nil)", info, status, err, CacheStatusValid)
		}
	})
}

func TestReadClientInformationWithFallbackAndCacheAuthStatus(t *testing.T) {
	startURL := "https://portal-a.awsapps.com/start"
	otherURL := "https://portal-b.awsapps.com/start"
	region := "ap-southeast-2"
	configPath := "/tmp/custom-portal.yaml"

	t.Run("reuses matching legacy cache when primary is missing", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		legacyPath := ClientInfoFileDestination(startURL, configPath, "access-token")
		WriteStructToFile(&ClientInformation{
			StartUrl:             startURL,
			AccessToken:          "legacy-token",
			AccessTokenExpiresAt: time.Now().Add(time.Hour),
		}, legacyPath)

		info, path, status, err := ReadClientInformationWithFallback(startURL, region, configPath)
		if err != nil || status != CacheStatusValid || info == nil || info.AccessToken != "legacy-token" || path != legacyPath {
			t.Fatalf("got (%v, %q, %s, %v), want valid legacy reuse from %q", info, path, status, err, legacyPath)
		}
		if got := CacheAuthStatus(startURL, region, configPath); got != "Authenticated" {
			t.Errorf("CacheAuthStatus() = %q, want Authenticated", got)
		}
	})

	t.Run("rejects mismatched legacy cache", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		defaultLegacy := ClientInfoFileDestination(startURL, "", "access-token")
		WriteStructToFile(&ClientInformation{
			StartUrl:             otherURL,
			AccessToken:          "other-token",
			AccessTokenExpiresAt: time.Now().Add(time.Hour),
		}, defaultLegacy)

		info, _, status, _ := ReadClientInformationWithFallback(startURL, region, configPath)
		if status != CacheStatusMissing || info != nil {
			t.Fatalf("expected mismatched legacy cache to be rejected, got (%v, %s)", info, status)
		}
		if got := CacheAuthStatus(startURL, region, configPath); got != "Not authenticated" {
			t.Errorf("CacheAuthStatus() = %q, want Not authenticated", got)
		}
	})

	t.Run("primary cache takes precedence and reports expired", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		primaryPath := PortalCacheFileDestination(startURL, region, "access-token")
		legacyPath := ClientInfoFileDestination(startURL, "", "access-token")
		WriteStructToFile(&ClientInformation{
			StartUrl:             startURL,
			Region:               region,
			AccessToken:          "expired-primary",
			AccessTokenExpiresAt: time.Now().Add(-time.Minute),
		}, primaryPath)
		WriteStructToFile(&ClientInformation{
			StartUrl:             startURL,
			AccessToken:          "valid-legacy",
			AccessTokenExpiresAt: time.Now().Add(time.Hour),
		}, legacyPath)

		info, path, status, _ := ReadClientInformationWithFallback(startURL, region, configPath)
		if status != CacheStatusExpired || path != primaryPath || info == nil || info.AccessToken != "expired-primary" {
			t.Fatalf("expected primary expired cache, got (%v, %q, %s)", info, path, status)
		}
		if got := CacheAuthStatus(startURL, region, configPath); got != "Expired" {
			t.Errorf("CacheAuthStatus() = %q, want Expired", got)
		}
	})
}

func TestRemovePortalTokenCache(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	portalA := "https://portal-a.awsapps.com/start"
	portalB := "https://portal-b.awsapps.com/start"
	region := "ap-southeast-2"
	configPath := "/tmp/config.yaml"

	primaryA := PortalCacheFileDestination(portalA, region, "access-token")
	primaryB := PortalCacheFileDestination(portalB, region, "access-token")
	legacyA := ClientInfoFileDestination(portalA, configPath, "access-token")
	defaultLegacyB := ClientInfoFileDestination(portalB, "", "access-token")

	WriteStructToFile(&ClientInformation{StartUrl: portalA, Region: region, AccessTokenExpiresAt: time.Now().Add(time.Hour)}, primaryA)
	WriteStructToFile(&ClientInformation{StartUrl: portalB, Region: region, AccessTokenExpiresAt: time.Now().Add(time.Hour)}, primaryB)
	WriteStructToFile(&ClientInformation{StartUrl: portalA, AccessTokenExpiresAt: time.Now().Add(time.Hour)}, legacyA)
	WriteStructToFile(&ClientInformation{StartUrl: portalB, AccessTokenExpiresAt: time.Now().Add(time.Hour)}, defaultLegacyB)

	if err := RemovePortalTokenCache(portalA, region, configPath); err != nil {
		t.Fatalf("RemovePortalTokenCache() error = %v", err)
	}
	if _, err := os.Stat(primaryA); !os.IsNotExist(err) {
		t.Errorf("expected portal A primary cache removed, err=%v", err)
	}
	if _, err := os.Stat(legacyA); !os.IsNotExist(err) {
		t.Errorf("expected portal A matching legacy cache removed, err=%v", err)
	}
	if _, err := os.Stat(primaryB); err != nil {
		t.Errorf("expected portal B primary cache preserved, err=%v", err)
	}
	if _, err := os.Stat(defaultLegacyB); err != nil {
		t.Errorf("expected portal B legacy cache preserved, err=%v", err)
	}

	// Removing again when absent should succeed cleanly.
	if err := RemovePortalTokenCache(portalA, region, configPath); err != nil {
		t.Fatalf("expected nil removing absent cache, got %v", err)
	}
}

func TestPortalScopedLocking(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	portalA := "https://portal-a.awsapps.com/start"
	portalB := "https://portal-b.awsapps.com/start"
	region := "ap-southeast-2"

	lockA := PortalLockFilePath(portalA, region)
	lockB := PortalLockFilePath(portalB, region)

	ownerA, err := acquireLockFile(lockA, now)
	if err != nil {
		t.Fatalf("acquire portal A lock failed: %v", err)
	}
	// Independent portal must not be blocked.
	ownerB, err := acquireLockFile(lockB, now)
	if err != nil {
		t.Fatalf("expected portal B lock to succeed while portal A is locked, got: %v", err)
	}
	releaseLockFile(lockB, ownerB)

	// Same portal must be blocked while fresh (including at 2 minutes under 3-minute stale window).
	if _, err := acquireLockFile(lockA, now.Add(2*time.Minute)); err == nil {
		t.Fatalf("expected portal A lock to block while fresh")
	}

	// Stale lock (older than 3 minutes) must be cleared and re-acquired.
	ownerA2, err := acquireLockFile(lockA, now.Add(4*time.Minute))
	if err != nil {
		t.Fatalf("expected stale lock to be cleared and re-acquired, got: %v", err)
	}
	if ownerA2 == ownerA {
		t.Fatalf("expected distinct owner token after stale lock reclamation")
	}
	// Previous owner must not delete the new owner's active lock.
	releaseLockFile(lockA, ownerA)
	if _, err := os.Stat(lockA); err != nil {
		t.Fatalf("expected stale owner release not to remove active lock: %v", err)
	}
	releaseLockFile(lockA, ownerA2)
	if _, err := os.Stat(lockA); !os.IsNotExist(err) {
		t.Fatalf("expected current owner release to remove lock, statErr=%v", err)
	}

	// Corrupt lock file with old ModTime should also be cleared and re-acquired.
	if err := os.WriteFile(lockA, []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	oldMod := now.Add(-4 * time.Minute)
	if err := os.Chtimes(lockA, oldMod, oldMod); err != nil {
		t.Fatal(err)
	}
	ownerCorrupt, err := acquireLockFile(lockA, now)
	if err != nil {
		t.Fatalf("expected stale corrupt lock to be cleared, got: %v", err)
	}
	releaseLockFile(lockA, ownerCorrupt)

	// Non-NotExist error when reading an existing lock path must be returned instead of lockedAuthFlowMsg.
	dirLock := PortalLockFilePath("https://portal-err-lock.awsapps.com/start", region)
	if err := os.Mkdir(dirLock, 0700); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dirLock)
	_, err = acquireLockFile(dirLock, now)
	if err == nil {
		t.Fatal("expected error when lock path is unreadable")
	}
	if strings.Contains(err.Error(), lockedAuthFlowMsg) {
		t.Fatalf("expected underlying read/stat error, got active lock message: %v", err)
	}
}

func TestProcessClientInformationForPortalDiagnosticsAndRecovery(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("TMPDIR", t.TempDir())
	oldConfig := Config
	Config = RuntimeConfig{Headless: true}
	t.Cleanup(func() { Config = oldConfig })

	logs := withObservedZap(t)
	startURL := "https://portal-a.awsapps.com/start"
	region := "ap-southeast-2"
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	timer := mockTime{now: now}

	primaryPath := PortalCacheFileDestination(startURL, region, "access-token")
	if err := os.MkdirAll(filepath.Dir(primaryPath), 0700); err != nil {
		t.Fatal(err)
	}
	// Write corrupt JSON cache to verify warning + re-registration instead of Fatal.
	if err := os.WriteFile(primaryPath, []byte("{invalid-json"), 0600); err != nil {
		t.Fatal(err)
	}

	clientID := "cid"
	clientSecret := "super-secret-value"
	var expiresAt int64 = now.Add(time.Hour).Unix()
	deviceCode := "dev-code"
	verifyURI := "https://verify.example/code"
	accessToken := "super-secret-token"
	var expiresIn int64 = 3600

	mockClient := MockSSOOIDCClient{
		RegisterClientOutput: ssooidc.RegisterClientOutput{
			ClientId:              &clientID,
			ClientSecret:          &clientSecret,
			ClientSecretExpiresAt: &expiresAt,
		},
		StartDeviceAuthorizationOutput: ssooidc.StartDeviceAuthorizationOutput{
			DeviceCode:              &deviceCode,
			VerificationUriComplete: &verifyURI,
		},
		CreateTokenOutput: ssooidc.CreateTokenOutput{
			AccessToken: &accessToken,
			ExpiresIn:   &expiresIn,
		},
	}

	info, err := processClientInformationForPortal(mockClient, timer, startURL, region, "")
	if err != nil {
		t.Fatalf("expected recovery from invalid cache, got error: %v", err)
	}
	if info.StartUrl != startURL || info.Region != region || info.AccessToken != accessToken {
		t.Fatalf("unexpected ClientInformation: %+v", info)
	}
	if wantExp := now.Add(55 * time.Minute); !info.AccessTokenExpiresAt.Equal(wantExp) {
		t.Errorf("AccessTokenExpiresAt = %v, want %v", info.AccessTokenExpiresAt, wantExp)
	}

	// Lock must be released after completion.
	if _, statErr := os.Stat(PortalLockFilePath(startURL, region)); !os.IsNotExist(statErr) {
		t.Errorf("expected lock file to be released, statErr=%v", statErr)
	}

	// Re-running should reuse the newly written valid cache.
	reused, err := processClientInformationForPortal(MockSSOOIDCClient{
		RegisterClientErr: errors.New("should not re-register"),
	}, timer, startURL, region, "")
	if err != nil || reused.AccessToken != accessToken {
		t.Fatalf("expected valid cache reuse, got (%v, %v)", reused, err)
	}

	// Verify logs contain expected diagnostics and never leak secrets or %!s(<nil>).
	allLogs := make([]string, 0, logs.Len())
	for _, entry := range logs.All() {
		allLogs = append(allLogs, entry.Message)
		if strings.Contains(entry.Message, "%!s(<nil>)") {
			t.Errorf("log contained formatting bug %%!s(<nil>): %q", entry.Message)
		}
		if strings.Contains(entry.Message, accessToken) || strings.Contains(entry.Message, clientSecret) {
			t.Errorf("log leaked secret material: %q", entry.Message)
		}
	}
	joined := strings.Join(allLogs, "\n")
	if !strings.Contains(joined, "Invalid cached authentication") {
		t.Errorf("expected invalid cache warning in logs, got:\n%s", joined)
	}
	if !strings.Contains(joined, "Authentication reused") {
		t.Errorf("expected authentication reused log, got:\n%s", joined)
	}
}

func TestProcessClientInformationForPortalReleasesLockOnError(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("TMPDIR", t.TempDir())
	oldConfig := Config
	Config = RuntimeConfig{Headless: true}
	t.Cleanup(func() { Config = oldConfig })

	startURL := "https://portal-err.awsapps.com/start"
	region := "ap-southeast-2"
	clientID := "cid"
	clientSecret := "csecret"
	var expiresAt int64 = time.Now().Add(time.Hour).Unix()
	deviceCode := "dev-code"
	verifyURI := "https://verify.example/code"

	mockClient := MockSSOOIDCClient{
		RegisterClientOutput: ssooidc.RegisterClientOutput{
			ClientId:              &clientID,
			ClientSecret:          &clientSecret,
			ClientSecretExpiresAt: &expiresAt,
		},
		StartDeviceAuthorizationOutput: ssooidc.StartDeviceAuthorizationOutput{
			DeviceCode:              &deviceCode,
			VerificationUriComplete: &verifyURI,
		},
		CreateTokenErr: errors.New("network failure"),
	}

	_, err := processClientInformationForPortal(mockClient, Time{}, startURL, region, "")
	if err == nil {
		t.Fatal("expected error from processClientInformationForPortal")
	}
	if _, statErr := os.Stat(PortalLockFilePath(startURL, region)); !os.IsNotExist(statErr) {
		t.Errorf("expected portal lock to be released on error, statErr=%v", statErr)
	}
}

func Test_retrieveToken(t *testing.T) {
	mt := mockTime{}
	at := "accessToken"

	t.Run("falls back to 8h minus 5m when ExpiresIn is nil", func(t *testing.T) {
		want := ClientInformation{AccessToken: at, AccessTokenExpiresAt: mt.Now().Add(time.Hour*8 - time.Minute*5)}
		mockClient := MockSSOOIDCClient{CreateTokenOutput: ssooidc.CreateTokenOutput{
			AccessToken: &at,
		}}

		got, err := retrieveToken(mockClient, mt, &ClientInformation{})
		if err != nil {
			t.Fatalf("retrieveToken() unexpected error: %v", err)
		}
		if !reflect.DeepEqual(*got, want) {
			t.Errorf("retrieveToken() = got %v, want %v", *got, want)
		}
	})

	t.Run("uses server ExpiresIn minus 5m safety buffer", func(t *testing.T) {
		var expiresIn int64 = 7200
		want := ClientInformation{AccessToken: at, AccessTokenExpiresAt: mt.Now().Add(2*time.Hour - 5*time.Minute)}
		mockClient := MockSSOOIDCClient{CreateTokenOutput: ssooidc.CreateTokenOutput{
			AccessToken: &at,
			ExpiresIn:   &expiresIn,
		}}

		got, err := retrieveToken(mockClient, mt, &ClientInformation{})
		if err != nil {
			t.Fatalf("retrieveToken() unexpected error: %v", err)
		}
		if !reflect.DeepEqual(*got, want) {
			t.Errorf("retrieveToken() = got %v, want %v", *got, want)
		}
	})

	t.Run("returns non-awserr error instead of hanging", func(t *testing.T) {
		boom := errors.New("connection reset")
		mockClient := MockSSOOIDCClient{CreateTokenErr: boom}

		got, err := retrieveToken(mockClient, mt, &ClientInformation{})
		if !errors.Is(err, boom) || got != nil {
			t.Fatalf("retrieveToken() = (%v, %v), want (nil, %v)", got, err, boom)
		}
	})

	t.Run("returns non-pending awserr cleanly", func(t *testing.T) {
		awsErr := awserr.New("AccessDeniedException", "denied", nil)
		mockClient := MockSSOOIDCClient{CreateTokenErr: awsErr}

		got, err := retrieveToken(mockClient, mt, &ClientInformation{})
		if err == nil || got != nil {
			t.Fatalf("retrieveToken() = (%v, %v), want (nil, awserr)", got, err)
		}
	})
}

func TestClientInformation_isExpired(t *testing.T) {
	type fields struct {
		AccessTokenExpiresAt time.Time
	}
	tests := []struct {
		name   string
		fields fields
		want   bool
	}{
		{
			name: "Should recognize a non-expired token",
			fields: fields{
				AccessTokenExpiresAt: time.Now().Add(time.Hour*8 - time.Minute*5),
			},
			want: false,
		},
		{
			name: "Should recognize an expired token",
			fields: fields{
				AccessTokenExpiresAt: time.Now().Add(-8 * time.Hour),
			},
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ati := ClientInformation{
				AccessTokenExpiresAt: tt.fields.AccessTokenExpiresAt,
			}
			if got := ati.isExpired(); got != tt.want {
				t.Errorf("isExpired() = %v, want %v", got, tt.want)
			}
		})
	}
}
