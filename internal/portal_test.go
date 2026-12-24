package internal

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestAppConfigLegacyAndMultiPortalYAMLRoundTrip(t *testing.T) {
	t.Run("legacy single-portal round-trip", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "nested")
		configPath := filepath.Join(dir, "config.yml")
		want := AppConfig{
			StartUrl: "https://legacy.awsapps.com/start",
			Region:   "ap-southeast-2",
		}

		if err := WriteAppConfig(configPath, want); err != nil {
			t.Fatalf("WriteAppConfig failed: %v", err)
		}

		assertFileMode(t, configPath, 0600)
		assertFileMode(t, dir, 0700)

		raw, err := os.ReadFile(configPath)
		if err != nil {
			t.Fatalf("ReadFile failed: %v", err)
		}
		text := string(raw)
		if strings.Contains(text, "default-portal:") || strings.Contains(text, "portals:") {
			t.Fatalf("legacy YAML should omit multi-portal fields, got:\n%s", text)
		}

		got, err := ReadAppConfig(configPath)
		if err != nil {
			t.Fatalf("ReadAppConfig failed: %v", err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("multi-portal round-trip", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.yml")
		want := AppConfig{
			Region:        "ap-southeast-2",
			DefaultPortal: "nine",
			Portals: map[string]PortalConfig{
				"nine": {
					StartURL: "https://nine.awsapps.com/start",
				},
				"international": {
					StartURL: "https://international.awsapps.com/start",
					Region:   "eu-west-1",
				},
			},
		}

		if err := WriteAppConfig(configPath, want); err != nil {
			t.Fatalf("WriteAppConfig failed: %v", err)
		}
		assertFileMode(t, configPath, 0600)

		raw, err := os.ReadFile(configPath)
		if err != nil {
			t.Fatalf("ReadFile failed: %v", err)
		}
		text := string(raw)
		if strings.Contains(text, "\nstart-url:") || strings.HasPrefix(text, "start-url:") {
			t.Fatalf("multi-portal YAML should omit empty top-level start-url, got:\n%s", text)
		}

		got, err := ReadAppConfig(configPath)
		if err != nil {
			t.Fatalf("ReadAppConfig failed: %v", err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("missing file returns zero config and nil error", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "missing.yml")
		got, err := ReadAppConfig(configPath)
		if err != nil {
			t.Fatalf("expected nil error for missing file, got: %v", err)
		}
		if !reflect.DeepEqual(got, AppConfig{}) {
			t.Fatalf("expected zero AppConfig, got: %+v", got)
		}
	})

	t.Run("parse error returns wrapped error", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "broken.yml")
		if err := os.WriteFile(configPath, []byte(":\n  - [invalid yaml"), 0600); err != nil {
			t.Fatalf("WriteFile failed: %v", err)
		}
		_, err := ReadAppConfig(configPath)
		if err == nil {
			t.Fatal("expected parse error, got nil")
		}
		var typeErr *yaml.TypeError
		if !strings.Contains(err.Error(), "parse config") && !errors.As(err, &typeErr) {
			t.Fatalf("expected wrapped parse error, got: %v", err)
		}
	})
}

func TestActivePortalState(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cfg")
	configPath := filepath.Join(dir, "config.yml")

	wantPath := filepath.Join(dir, ".active-portal")
	if got := ActivePortalStatePath(configPath); got != wantPath {
		t.Fatalf("ActivePortalStatePath() = %q, want %q", got, wantPath)
	}

	// Missing state file returns empty string, nil error.
	got, err := ReadActivePortal(configPath)
	if err != nil || got != "" {
		t.Fatalf("ReadActivePortal(missing) = (%q, %v), want (\"\", nil)", got, err)
	}

	// Clear missing state file is a no-op.
	if err := ClearActivePortal(configPath); err != nil {
		t.Fatalf("ClearActivePortal(missing) failed: %v", err)
	}

	// Invalid portal name rejected.
	if err := WriteActivePortal(configPath, "../evil"); err == nil {
		t.Fatal("expected WriteActivePortal to reject invalid name")
	}

	// Write persists trimmed value atomically with mode 0600.
	if err := WriteActivePortal(configPath, "streamco"); err != nil {
		t.Fatalf("WriteActivePortal failed: %v", err)
	}
	assertFileMode(t, wantPath, 0600)
	assertFileMode(t, dir, 0700)

	got, err = ReadActivePortal(configPath)
	if err != nil || got != "streamco" {
		t.Fatalf("ReadActivePortal() = (%q, %v), want (\"streamco\", nil)", got, err)
	}

	// Overwrite updates value cleanly without leaving temp files.
	if err := WriteActivePortal(configPath, "nine"); err != nil {
		t.Fatalf("WriteActivePortal overwrite failed: %v", err)
	}
	got, err = ReadActivePortal(configPath)
	if err != nil || got != "nine" {
		t.Fatalf("ReadActivePortal() after overwrite = (%q, %v), want (\"nine\", nil)", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != ".active-portal" {
		t.Fatalf("unexpected files in state dir: %v", entries)
	}

	// Clear removes state file.
	if err := ClearActivePortal(configPath); err != nil {
		t.Fatalf("ClearActivePortal failed: %v", err)
	}
	got, err = ReadActivePortal(configPath)
	if err != nil || got != "" {
		t.Fatalf("ReadActivePortal() after clear = (%q, %v), want (\"\", nil)", got, err)
	}
}

func TestValidatePortalName(t *testing.T) {
	valid := []string{"nine", "streamco", "prod-au", "corp_1", "org.eu"}
	for _, name := range valid {
		if err := ValidatePortalName(name); err != nil {
			t.Errorf("ValidatePortalName(%q) unexpected error: %v", name, err)
		}
	}

	invalid := []string{
		"",
		" ",
		" nine",
		"nine ",
		"nine prod",
		"nine\tprod",
		"nine\nprod",
		"a/b",
		`a\b`,
		".",
		"..",
	}
	for _, name := range invalid {
		if err := ValidatePortalName(name); err == nil {
			t.Errorf("ValidatePortalName(%q) expected error, got nil", name)
		}
	}
}

func TestValidateAppConfig(t *testing.T) {
	t.Run("valid multi-portal config", func(t *testing.T) {
		cfg := AppConfig{
			Region:        "ap-southeast-2",
			DefaultPortal: "nine",
			Portals: map[string]PortalConfig{
				"nine":     {StartURL: "https://nine.awsapps.com/start"},
				"streamco": {StartURL: "https://streamco.awsapps.com/start", Region: "eu-west-1"},
			},
		}
		if err := ValidateAppConfig(cfg); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("valid legacy config", func(t *testing.T) {
		cfg := AppConfig{
			StartUrl: "https://legacy.awsapps.com/start",
			Region:   "ap-southeast-2",
		}
		if err := ValidateAppConfig(cfg); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("invalid portal name", func(t *testing.T) {
		cfg := AppConfig{
			Portals: map[string]PortalConfig{
				"bad name": {StartURL: "https://bad.awsapps.com/start"},
			},
		}
		if err := ValidateAppConfig(cfg); err == nil {
			t.Fatal("expected error for invalid portal name")
		}
	})

	t.Run("missing start-url", func(t *testing.T) {
		cfg := AppConfig{
			Portals: map[string]PortalConfig{
				"nine": {Region: "ap-southeast-2"},
			},
		}
		if err := ValidateAppConfig(cfg); err == nil {
			t.Fatal("expected error for missing start-url")
		}
	})

	t.Run("unknown default-portal", func(t *testing.T) {
		cfg := AppConfig{
			DefaultPortal: "ghost",
			Portals: map[string]PortalConfig{
				"nine": {StartURL: "https://nine.awsapps.com/start"},
			},
		}
		err := ValidateAppConfig(cfg)
		if !errors.Is(err, ErrPortalNotFound) {
			t.Fatalf("expected ErrPortalNotFound, got: %v", err)
		}
	})
}

func TestResolvePortalPrecedence(t *testing.T) {
	multiCfg := AppConfig{
		Region:        "ap-southeast-2",
		DefaultPortal: "nine",
		Portals: map[string]PortalConfig{
			"nine": {
				StartURL: "https://nine.awsapps.com/start",
			},
			"streamco": {
				StartURL: "https://streamco.awsapps.com/start",
				Region:   "us-east-1",
			},
			"international": {
				StartURL: "https://intl.awsapps.com/start",
				Region:   "eu-west-1",
			},
		},
	}

	t.Run("1. explicit --portal wins over active and default", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.yml")
		if err := WriteActivePortal(configPath, "streamco"); err != nil {
			t.Fatal(err)
		}
		got, err := ResolvePortal(multiCfg, PortalResolveOptions{
			ExplicitPortal: "international",
			ConfigPath:     configPath,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := PortalContext{
			Name:     "international",
			StartURL: "https://intl.awsapps.com/start",
			Region:   "eu-west-1",
		}
		if got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("1. explicit unknown --portal returns ErrPortalNotFound", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.yml")
		_, err := ResolvePortal(multiCfg, PortalResolveOptions{
			ExplicitPortal: "missing",
			ConfigPath:     configPath,
		})
		if !errors.Is(err, ErrPortalNotFound) {
			t.Fatalf("expected ErrPortalNotFound, got: %v", err)
		}
	})

	t.Run("2. active portal wins over default", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.yml")
		if err := WriteActivePortal(configPath, "streamco"); err != nil {
			t.Fatal(err)
		}
		got, err := ResolvePortal(multiCfg, PortalResolveOptions{ConfigPath: configPath})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := PortalContext{
			Name:     "streamco",
			StartURL: "https://streamco.awsapps.com/start",
			Region:   "us-east-1",
		}
		if got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("2. removed active portal returns descriptive error", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.yml")
		if err := WriteActivePortal(configPath, "deleted-portal"); err != nil {
			t.Fatal(err)
		}
		_, err := ResolvePortal(multiCfg, PortalResolveOptions{ConfigPath: configPath})
		if err == nil {
			t.Fatal("expected error for missing active portal")
		}
		if !errors.Is(err, ErrPortalNotFound) {
			t.Fatalf("expected ErrPortalNotFound, got: %v", err)
		}
		if !strings.Contains(err.Error(), "active portal") || !strings.Contains(err.Error(), "deleted-portal") {
			t.Fatalf("expected descriptive active portal error, got: %v", err)
		}
	})

	t.Run("3. default-portal used when no explicit or active portal", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.yml")
		got, err := ResolvePortal(multiCfg, PortalResolveOptions{ConfigPath: configPath})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		// Falls back to global cfg.Region when portal region is empty.
		want := PortalContext{
			Name:     "nine",
			StartURL: "https://nine.awsapps.com/start",
			Region:   "ap-southeast-2",
		}
		if got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("3. unknown default-portal returns ErrPortalNotFound", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.yml")
		cfg := AppConfig{
			Region:        "ap-southeast-2",
			DefaultPortal: "unknown",
			Portals: map[string]PortalConfig{
				"nine": {StartURL: "https://nine.awsapps.com/start"},
			},
		}
		_, err := ResolvePortal(cfg, PortalResolveOptions{ConfigPath: configPath})
		if !errors.Is(err, ErrPortalNotFound) {
			t.Fatalf("expected ErrPortalNotFound, got: %v", err)
		}
	})

	t.Run("4. sole configured portal auto-selected", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.yml")
		cfg := AppConfig{
			Region: "ap-southeast-2",
			Portals: map[string]PortalConfig{
				"only": {StartURL: "https://only.awsapps.com/start"},
			},
		}
		got, err := ResolvePortal(cfg, PortalResolveOptions{ConfigPath: configPath})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := PortalContext{
			Name:     "only",
			StartURL: "https://only.awsapps.com/start",
			Region:   "ap-southeast-2",
		}
		if got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("5. legacy single-portal config", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.yml")
		cfg := AppConfig{
			StartUrl: "https://legacy.awsapps.com/start",
			Region:   "eu-central-1",
		}
		got, err := ResolvePortal(cfg, PortalResolveOptions{ConfigPath: configPath})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := PortalContext{
			Name:     "",
			StartURL: "https://legacy.awsapps.com/start",
			Region:   "eu-central-1",
		}
		if got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("6. multiple portals without selection returns ErrPortalSelectionRequired", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.yml")
		cfg := AppConfig{
			Region: "ap-southeast-2",
			Portals: map[string]PortalConfig{
				"nine":     {StartURL: "https://nine.awsapps.com/start"},
				"streamco": {StartURL: "https://streamco.awsapps.com/start"},
			},
		}
		_, err := ResolvePortal(cfg, PortalResolveOptions{ConfigPath: configPath})
		if !errors.Is(err, ErrPortalSelectionRequired) {
			t.Fatalf("expected ErrPortalSelectionRequired, got: %v", err)
		}
	})

	t.Run("7. unnamed portal from explicit start-url and region overrides", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.yml")
		got, err := ResolvePortal(AppConfig{}, PortalResolveOptions{
			ConfigPath:       configPath,
			StartURLOverride: "https://override.awsapps.com/start",
			RegionOverride:   "us-west-2",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := PortalContext{
			Name:     "",
			StartURL: "https://override.awsapps.com/start",
			Region:   "us-west-2",
		}
		if got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("8. nothing configured returns ErrNoPortalsConfigured", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.yml")
		_, err := ResolvePortal(AppConfig{}, PortalResolveOptions{ConfigPath: configPath})
		if !errors.Is(err, ErrNoPortalsConfigured) {
			t.Fatalf("expected ErrNoPortalsConfigured, got: %v", err)
		}
	})

	t.Run("complete CLI overrides resolve directly in multi-portal config", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.yml")
		got, err := ResolvePortal(multiCfg, PortalResolveOptions{
			ConfigPath:       configPath,
			StartURLOverride: "https://override.awsapps.com/start",
			RegionOverride:   "us-west-2",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := PortalContext{
			Name:     "",
			StartURL: "https://override.awsapps.com/start",
			Region:   "us-west-2",
		}
		if got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}

		// Also takes precedence over active/default without --portal.
		cfgWithDefault := multiCfg
		cfgWithDefault.DefaultPortal = "nine"
		if err := WriteActivePortal(configPath, "streamco"); err != nil {
			t.Fatal(err)
		}
		gotWithDefault, err := ResolvePortal(cfgWithDefault, PortalResolveOptions{
			ConfigPath:       configPath,
			StartURLOverride: "https://override.awsapps.com/start",
			RegionOverride:   "us-west-2",
		})
		if err != nil {
			t.Fatalf("unexpected error with active/default portal: %v", err)
		}
		if gotWithDefault != want {
			t.Fatalf("got %+v, want %+v", gotWithDefault, want)
		}
	})

	t.Run("flag overrides clear portal name when identity differs", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.yml")
		got, err := ResolvePortal(multiCfg, PortalResolveOptions{
			ExplicitPortal:   "streamco",
			StartURLOverride: "https://custom.awsapps.com/start",
			RegionOverride:   "ap-northeast-1",
			ConfigPath:       configPath,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := PortalContext{
			Name:     "",
			StartURL: "https://custom.awsapps.com/start",
			Region:   "ap-northeast-1",
		}
		if got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}

		gotRegionMismatch, err := ResolvePortal(multiCfg, PortalResolveOptions{
			ExplicitPortal: "streamco",
			RegionOverride: "ap-northeast-1",
			ConfigPath:     configPath,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotRegionMismatch.Name != "" || gotRegionMismatch.Region != "ap-northeast-1" {
			t.Fatalf("expected cleared name on region override mismatch, got %+v", gotRegionMismatch)
		}

		gotMatching, err := ResolvePortal(multiCfg, PortalResolveOptions{
			ExplicitPortal:   "streamco",
			StartURLOverride: multiCfg.Portals["streamco"].StartURL,
			RegionOverride:   multiCfg.Portals["streamco"].Region,
			ConfigPath:       configPath,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotMatching.Name != "streamco" {
			t.Fatalf("expected matching overrides to keep portal name, got %+v", gotMatching)
		}
	})

	t.Run("missing final region returns error", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "config.yml")
		cfg := AppConfig{
			Portals: map[string]PortalConfig{
				"nine": {StartURL: "https://nine.awsapps.com/start"},
			},
		}
		if _, err := ResolvePortal(cfg, PortalResolveOptions{ConfigPath: configPath}); err == nil {
			t.Fatal("expected error for empty final region")
		}
	})
}

func TestPortalCRUDHelpers(t *testing.T) {
	cfg := AppConfig{Region: "ap-southeast-2"}

	if got := SortedPortalNames(cfg); len(got) != 0 {
		t.Fatalf("SortedPortalNames(empty) = %v, want empty", got)
	}

	if err := AddPortal(nil, "nine", "https://nine.awsapps.com/start", ""); err == nil {
		t.Fatal("expected error for nil config")
	}
	if err := AddPortal(&cfg, "bad name", "https://nine.awsapps.com/start", ""); err == nil {
		t.Fatal("expected error for invalid portal name")
	}
	if err := AddPortal(&cfg, "nine", "   ", ""); err == nil {
		t.Fatal("expected error for empty start-url")
	}

	if err := AddPortal(&cfg, "streamco", "https://streamco.awsapps.com/start", "us-east-1"); err != nil {
		t.Fatalf("AddPortal(streamco) failed: %v", err)
	}
	if err := AddPortal(&cfg, "nine", "https://nine.awsapps.com/start", ""); err != nil {
		t.Fatalf("AddPortal(nine) failed: %v", err)
	}
	if err := AddPortal(&cfg, "alpha", "https://alpha.awsapps.com/start", "eu-west-1"); err != nil {
		t.Fatalf("AddPortal(alpha) failed: %v", err)
	}
	if err := AddPortal(&cfg, "nine", "https://dup.awsapps.com/start", ""); err == nil {
		t.Fatal("expected error adding duplicate portal")
	}

	wantNames := []string{"alpha", "nine", "streamco"}
	if got := SortedPortalNames(cfg); !reflect.DeepEqual(got, wantNames) {
		t.Fatalf("SortedPortalNames() = %v, want %v", got, wantNames)
	}

	// Edit existing portal updates start-url and region.
	if err := EditPortal(&cfg, "nine", "https://nine-v2.awsapps.com/start", "eu-central-1"); err != nil {
		t.Fatalf("EditPortal failed: %v", err)
	}
	if got := cfg.Portals["nine"]; got != (PortalConfig{StartURL: "https://nine-v2.awsapps.com/start", Region: "eu-central-1"}) {
		t.Fatalf("unexpected edited portal: %+v", got)
	}

	// Edit can clear optional region override.
	if err := EditPortal(&cfg, "nine", "https://nine-v2.awsapps.com/start", ""); err != nil {
		t.Fatalf("EditPortal clear region failed: %v", err)
	}
	if got := cfg.Portals["nine"].Region; got != "" {
		t.Fatalf("expected cleared region, got %q", got)
	}

	// Edit error cases.
	if err := EditPortal(&cfg, "missing", "https://x.awsapps.com/start", ""); !errors.Is(err, ErrPortalNotFound) {
		t.Fatalf("expected ErrPortalNotFound, got: %v", err)
	}
	if err := EditPortal(&cfg, "nine", "", "eu-west-1"); err == nil {
		t.Fatal("expected error for empty start-url on edit")
	}

	// Remove non-default portal.
	cfg.DefaultPortal = "nine"
	removedDefault, err := RemovePortal(&cfg, "alpha")
	if err != nil {
		t.Fatalf("RemovePortal(alpha) failed: %v", err)
	}
	if removedDefault {
		t.Fatal("expected removedDefault=false when removing non-default portal")
	}
	if cfg.DefaultPortal != "nine" {
		t.Fatalf("expected default-portal to remain nine, got %q", cfg.DefaultPortal)
	}

	// Remove default portal clears DefaultPortal and reports removedDefault=true.
	removedDefault, err = RemovePortal(&cfg, "nine")
	if err != nil {
		t.Fatalf("RemovePortal(nine) failed: %v", err)
	}
	if !removedDefault {
		t.Fatal("expected removedDefault=true when removing default portal")
	}
	if cfg.DefaultPortal != "" {
		t.Fatalf("expected default-portal to be cleared, got %q", cfg.DefaultPortal)
	}

	// Remove missing portal returns ErrPortalNotFound.
	if _, err := RemovePortal(&cfg, "nine"); !errors.Is(err, ErrPortalNotFound) {
		t.Fatalf("expected ErrPortalNotFound, got: %v", err)
	}
}

func assertFileMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%q) failed: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s mode = %04o, want %04o", path, got, want)
	}
}
