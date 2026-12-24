package internal

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
)

const activePortalFileName = ".active-portal"

var (
	ErrPortalNotFound          = errors.New("portal not found")
	ErrPortalSelectionRequired = errors.New("portal selection required")
	ErrNoPortalsConfigured     = errors.New("no portals configured")
)

type PortalContext struct {
	Name     string
	StartURL string
	Region   string
}

type PortalResolveOptions struct {
	ExplicitPortal   string
	StartURLOverride string
	RegionOverride   string
	ConfigPath       string
	Interactive      bool
}

func ActivePortalStatePath(configPath string) string {
	return filepath.Join(filepath.Dir(ConfigFilePath(configPath)), activePortalFileName)
}

func ReadActivePortal(configPath string) (string, error) {
	statePath := ActivePortalStatePath(configPath)
	bytes, err := os.ReadFile(statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("read active portal state %q: %w", statePath, err)
	}
	return strings.TrimSpace(string(bytes)), nil
}

func WriteActivePortal(configPath, name string) error {
	if err := ValidatePortalName(name); err != nil {
		return err
	}
	statePath := ActivePortalStatePath(configPath)
	if err := writeFileAtomic(statePath, []byte(name+"\n"), 0600); err != nil {
		return fmt.Errorf("write active portal state %q: %w", statePath, err)
	}
	return nil
}

func ClearActivePortal(configPath string) error {
	statePath := ActivePortalStatePath(configPath)
	if err := os.Remove(statePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear active portal state %q: %w", statePath, err)
	}
	return nil
}

func ValidatePortalName(name string) error {
	if name == "" {
		return errors.New("portal name must not be empty")
	}
	if strings.TrimSpace(name) != name {
		return fmt.Errorf("portal name %q must not have leading or trailing whitespace", name)
	}
	for _, r := range name {
		if unicode.IsSpace(r) {
			return fmt.Errorf("portal name %q must not contain whitespace", name)
		}
		if r == '/' || r == '\\' || r == filepath.Separator {
			return fmt.Errorf("portal name %q must not contain path separators", name)
		}
	}
	if name == "." || name == ".." {
		return fmt.Errorf("portal name %q is not valid", name)
	}
	return nil
}

func ValidateAppConfig(cfg AppConfig) error {
	for _, name := range SortedPortalNames(cfg) {
		if err := ValidatePortalName(name); err != nil {
			return err
		}
		if strings.TrimSpace(cfg.Portals[name].StartURL) == "" {
			return fmt.Errorf("portal %q must have a start-url", name)
		}
	}
	if cfg.DefaultPortal != "" {
		if err := ValidatePortalName(cfg.DefaultPortal); err != nil {
			return fmt.Errorf("default-portal: %w", err)
		}
		if _, ok := cfg.Portals[cfg.DefaultPortal]; !ok {
			return fmt.Errorf("default-portal %q: %w", cfg.DefaultPortal, ErrPortalNotFound)
		}
	}
	return nil
}

func ResolvePortal(cfg AppConfig, opts PortalResolveOptions) (PortalContext, error) {
	var ctx PortalContext
	resolved := false

	// 1. Explicit --portal argument.
	if opts.ExplicitPortal != "" {
		portal, ok := cfg.Portals[opts.ExplicitPortal]
		if !ok {
			return PortalContext{}, fmt.Errorf("portal %q: %w", opts.ExplicitPortal, ErrPortalNotFound)
		}
		ctx = PortalContext{
			Name:     opts.ExplicitPortal,
			StartURL: portal.StartURL,
			Region:   portal.Region,
		}
		resolved = true
	}

	// 1b. Complete CLI overrides without explicit --portal resolve directly as an unnamed portal.
	if !resolved && strings.TrimSpace(opts.StartURLOverride) != "" && strings.TrimSpace(opts.RegionOverride) != "" {
		return PortalContext{
			Name:     "",
			StartURL: opts.StartURLOverride,
			Region:   opts.RegionOverride,
		}, nil
	}

	// 2. Persisted active portal.
	if !resolved {
		active, err := ReadActivePortal(opts.ConfigPath)
		if err != nil {
			return PortalContext{}, err
		}
		if active != "" {
			portal, ok := cfg.Portals[active]
			if !ok {
				return PortalContext{}, fmt.Errorf("active portal %q not found in config: %w", active, ErrPortalNotFound)
			}
			ctx = PortalContext{
				Name:     active,
				StartURL: portal.StartURL,
				Region:   portal.Region,
			}
			resolved = true
		}
	}

	// 3. Configured default-portal.
	if !resolved && cfg.DefaultPortal != "" {
		portal, ok := cfg.Portals[cfg.DefaultPortal]
		if !ok {
			return PortalContext{}, fmt.Errorf("default-portal %q not found in config: %w", cfg.DefaultPortal, ErrPortalNotFound)
		}
		ctx = PortalContext{
			Name:     cfg.DefaultPortal,
			StartURL: portal.StartURL,
			Region:   portal.Region,
		}
		resolved = true
	}

	// 4. Sole configured portal.
	if !resolved && len(cfg.Portals) == 1 {
		for name, portal := range cfg.Portals {
			ctx = PortalContext{
				Name:     name,
				StartURL: portal.StartURL,
				Region:   portal.Region,
			}
		}
		resolved = true
	}

	// 5. Legacy single-portal configuration.
	if !resolved && cfg.StartUrl != "" && len(cfg.Portals) == 0 {
		ctx = PortalContext{
			StartURL: cfg.StartUrl,
			Region:   cfg.Region,
		}
		resolved = true
	}

	if !resolved {
		// 6. Multiple portals configured without selection.
		if len(cfg.Portals) > 1 {
			return PortalContext{}, ErrPortalSelectionRequired
		}
		// 7. Complete CLI flag overrides with no configured portals.
		if opts.StartURLOverride != "" && opts.RegionOverride != "" {
			ctx = PortalContext{}
		} else {
			// 8. Nothing configured.
			return PortalContext{}, ErrNoPortalsConfigured
		}
	}

	effectiveStartURL := ctx.StartURL
	effectiveRegion := ctx.Region
	if effectiveRegion == "" {
		effectiveRegion = cfg.Region
	}

	if opts.StartURLOverride != "" {
		if opts.StartURLOverride != effectiveStartURL {
			ctx.Name = ""
		}
		ctx.StartURL = opts.StartURLOverride
	}
	if opts.RegionOverride != "" {
		if opts.RegionOverride != effectiveRegion {
			ctx.Name = ""
		}
		ctx.Region = opts.RegionOverride
	} else {
		ctx.Region = effectiveRegion
	}

	if strings.TrimSpace(ctx.StartURL) == "" {
		return PortalContext{}, fmt.Errorf("portal %q has empty start-url", ctx.Name)
	}
	if strings.TrimSpace(ctx.Region) == "" {
		return PortalContext{}, fmt.Errorf("portal %q has empty region", ctx.Name)
	}

	return ctx, nil
}

func SortedPortalNames(cfg AppConfig) []string {
	names := make([]string, 0, len(cfg.Portals))
	for name := range cfg.Portals {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func AddPortal(cfg *AppConfig, name, startURL, region string) error {
	if cfg == nil {
		return errors.New("config must not be nil")
	}
	if err := ValidatePortalName(name); err != nil {
		return err
	}
	startURL = strings.TrimSpace(startURL)
	region = strings.TrimSpace(region)
	if startURL == "" {
		return errors.New("portal start-url must not be empty")
	}
	if cfg.Portals == nil {
		cfg.Portals = make(map[string]PortalConfig)
	}
	if _, exists := cfg.Portals[name]; exists {
		return fmt.Errorf("portal %q already exists", name)
	}
	cfg.Portals[name] = PortalConfig{
		StartURL: startURL,
		Region:   region,
	}
	return nil
}

func EditPortal(cfg *AppConfig, name, startURL, region string) error {
	if cfg == nil {
		return errors.New("config must not be nil")
	}
	if err := ValidatePortalName(name); err != nil {
		return err
	}
	portal, exists := cfg.Portals[name]
	if !exists {
		return fmt.Errorf("portal %q: %w", name, ErrPortalNotFound)
	}
	startURL = strings.TrimSpace(startURL)
	region = strings.TrimSpace(region)
	if startURL == "" {
		return errors.New("portal start-url must not be empty")
	}
	portal.StartURL = startURL
	portal.Region = region
	cfg.Portals[name] = portal
	return nil
}

func RemovePortal(cfg *AppConfig, name string) (removedDefault bool, err error) {
	if cfg == nil {
		return false, errors.New("config must not be nil")
	}
	if err := ValidatePortalName(name); err != nil {
		return false, err
	}
	if _, exists := cfg.Portals[name]; !exists {
		return false, fmt.Errorf("portal %q: %w", name, ErrPortalNotFound)
	}
	delete(cfg.Portals, name)
	if cfg.DefaultPortal == name {
		cfg.DefaultPortal = ""
		removedDefault = true
	}
	return removedDefault, nil
}
