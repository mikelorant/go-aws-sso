package internal

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/lithammer/fuzzysearch/fuzzy"
	. "github.com/theurichde/go-aws-sso/pkg/sso"
	"github.com/urfave/cli/v2"
	"go.uber.org/zap"
	"gopkg.in/yaml.v3"
)

type PortalConfig struct {
	StartURL string `yaml:"start-url"`
	Region   string `yaml:"region,omitempty"`
}

type AppConfig struct {
	StartUrl      string                  `yaml:"start-url,omitempty"`
	Region        string                  `yaml:"region,omitempty"`
	DefaultPortal string                  `yaml:"default-portal,omitempty"`
	Portals       map[string]PortalConfig `yaml:"portals,omitempty"`
}

func promptStartUrl(prompt Prompt, dfault string) string {
	return prompt.Prompt("SSO Start URL", dfault)
}

func promptRegion(prompt Prompt) string {
	_, region := prompt.Select("Select your AWS Region. Hint: FuzzySearch supported", AwsRegions, func(input string, index int) bool {
		target := AwsRegions[index]
		return fuzzy.MatchFold(input, target)
	})
	return region
}

func GenerateConfigAction(context *cli.Context) error {

	prompter := Prompter{}
	startUrl := context.String("start-url")
	region := context.String("region")

	if startUrl == "" {
		startUrl = promptStartUrl(prompter, "")
	}

	if region == "" {
		region = promptRegion(prompter)
	}

	appConfig := AppConfig{
		StartUrl: startUrl,
		Region:   region,
	}

	configFile := ConfigFilePath(context.String("config-path"))
	err := writeConfig(configFile, appConfig)
	return err
}

func EditConfigAction(context *cli.Context) error {

	configFile := ConfigFilePath(context.String("config-path"))
	if _, err := os.Stat(configFile); os.IsNotExist(err) {
		return GenerateConfigAction(context)
	} else if err != nil {
		return err
	}
	config := ReadConfig(configFile)

	prompter := Prompter{}
	config.StartUrl = promptStartUrl(prompter, config.StartUrl)
	config.Region = promptRegion(prompter)

	err := writeConfig(configFile, *config)
	check(err)
	return err

}

func ReadConfig(filePath string) *AppConfig {

	bytes, err := os.ReadFile(filePath)
	check(err)
	appConfig := AppConfig{}
	err = yaml.Unmarshal(bytes, &appConfig)
	check(err)
	return &appConfig
}

func ReadAppConfig(configPath string) (AppConfig, error) {
	filePath := ConfigFilePath(configPath)
	bytes, err := os.ReadFile(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return AppConfig{}, nil
		}
		return AppConfig{}, fmt.Errorf("read config %q: %w", filePath, err)
	}
	var appConfig AppConfig
	if err := yaml.Unmarshal(bytes, &appConfig); err != nil {
		return AppConfig{}, fmt.Errorf("parse config %q: %w", filePath, err)
	}
	return appConfig, nil
}

func WriteAppConfig(configPath string, cfg AppConfig) error {
	bytes, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	filePath := ConfigFilePath(configPath)
	if err := writeFileAtomic(filePath, bytes, 0600); err != nil {
		return fmt.Errorf("write config %q: %w", filePath, err)
	}
	return nil
}

func writeFileAtomic(filePath string, data []byte, perm os.FileMode) error {
	// Use OS-specific separators for Windows support.
	base := filepath.Dir(filePath)
	if err := os.MkdirAll(base, 0700); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(base, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filePath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func writeConfig(filePath string, ac AppConfig) error {
	target := ConfigFilePath(filePath)
	if err := WriteAppConfig(target, ac); err != nil {
		return err
	}
	zap.S().Infof("Config file generated: %s", target)
	return nil
}

func ConfigFilePath(configPath string) string {
	if configPath != "" {
		return configPath
	}

	configDir, err := os.UserConfigDir()
	check(err)
	// Use OS-specific separators for Windows support.
	return filepath.Join(configDir, "go-aws-sso", "config.yml")
}
