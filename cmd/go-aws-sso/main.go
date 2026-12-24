package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/aws/aws-sdk-go/aws/awserr"
	"github.com/aws/aws-sdk-go/service/sso"
	"github.com/aws/aws-sdk-go/service/sso/ssoiface"
	"github.com/aws/aws-sdk-go/service/ssooidc/ssooidciface"
	"github.com/lithammer/fuzzysearch/fuzzy"
	. "github.com/theurichde/go-aws-sso/internal"
	. "github.com/theurichde/go-aws-sso/pkg/sso"
	"github.com/urfave/cli/v2"
	"github.com/urfave/cli/v2/altsrc"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

var (
	version = "dev"
	commit  = "unknown"
	date    = time.Now().String()

	stdinIsTerminal = func() bool {
		info, err := os.Stdin.Stat()
		return err == nil && info.Mode()&os.ModeCharDevice != 0
	}
	stdoutIsTerminal = func() bool {
		info, err := os.Stdout.Stat()
		return err == nil && info.Mode()&os.ModeCharDevice != 0
	}
)

func main() {
	app := buildApp()
	if err := app.Run(os.Args); err != nil {
		// Write to stderr directly so --quiet (zap.NewNop) cannot hide errors or exit 0.
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func buildApp() *cli.App {
	configFlags := []cli.Flag{
		&cli.StringFlag{
			Name:    "start-url",
			Aliases: []string{"u"},
			Usage:   "set / override the SSO login start-url. (Example: https://my-login.awsapps.com/start#/)",
		},
		&cli.StringFlag{
			Name:    "region",
			Aliases: []string{"r"},
			Usage:   "set / override the AWS region",
		},
	}

	portalFlag := &cli.StringFlag{
		Name:  "portal",
		Usage: "select or override the configured SSO portal for this invocation",
	}

	// Only apply altsrc to non-portal flags so top-level YAML region/start-url
	// never masquerades as an explicit CLI override for multi-portal configs.
	yamlBackedFlags := []cli.Flag{
		altsrc.NewStringFlag(&cli.StringFlag{
			Name:    "profile",
			Aliases: []string{"p"},
			Value:   "default",
			Usage:   "the profile name you want to set in your ~/.aws/credentials file",
		}),
		altsrc.NewBoolFlag(&cli.BoolFlag{
			Name:  "persist",
			Usage: "whether or not you want to write your short-living credentials to ~/.aws/credentials",
		}),
	}

	commonFlags := []cli.Flag{
		&cli.BoolFlag{
			Name:  "force",
			Usage: "removes the temporary access token and forces the retrieval of a new token",
			Value: false,
		},
		&cli.BoolFlag{
			Name:  "debug",
			Usage: "enables debug logging",
			Value: false,
		},
		&cli.BoolFlag{
			Name:  "headless",
			Usage: "show the verification URL without opening it in a browser",
			Value: false,
		},
	}

	initialFlags := append([]cli.Flag{}, configFlags...)
	initialFlags = append(initialFlags, yamlBackedFlags...)
	initialFlags = append(initialFlags, commonFlags...)

	assumeExtraFlags := []cli.Flag{
		portalFlag,
		altsrc.NewStringFlag(&cli.StringFlag{
			Name:    "role-name",
			Aliases: []string{"n"},
			Usage:   "The role name you want to assume",
		}),
		altsrc.NewStringFlag(&cli.StringFlag{
			Name:    "account-id",
			Aliases: []string{"a"},
			Usage:   "The account id where your role lives in",
		}),
		&cli.BoolFlag{
			Name:    "quiet",
			Usage:   "disables logger output",
			Aliases: []string{"q"},
			Value:   false,
		},
	}
	assumeYamlFlags := append(append([]cli.Flag{}, yamlBackedFlags...), assumeExtraFlags[1:3]...)

	cli.VersionPrinter = func(c *cli.Context) {
		fmt.Printf("Version: %s\nCommit: %s\nBuild Time: %s\n", version, commit, date)
	}

	commands := []*cli.Command{
		{
			Name:  "config",
			Usage: "Handles configuration. Note: Config location defaults to $HOME/$CONFIG_DIR/go-aws-sso/config.yml",
			Subcommands: []*cli.Command{
				{
					Name:        "generate",
					Usage:       "Generate a config file",
					Description: "Generates a config file. All available properties are interactively prompted if not set with command options.\nOverrides the existing config file!",
					Action:      GenerateConfigAction,
					Flags:       configFlags,
				},
				{
					Name:        "edit",
					Usage:       "Edit the config file",
					Description: "Edit the config file. All available properties are interactively prompted.\nOverrides the existing config file!",
					Action:      EditConfigAction,
				},
			},
		},
		{
			Name:  "portal",
			Usage: "Manage configured SSO portals",
			Subcommands: []*cli.Command{
				{
					Name:            "add",
					Usage:           "Add a named SSO portal to the configuration",
					ArgsUsage:       "[name]",
					SkipFlagParsing: true,
					Flags: append(append([]cli.Flag{}, configFlags...), &cli.BoolFlag{
						Name:  "default",
						Usage: "set this portal as the default-portal in config",
					}),
					Action: func(c *cli.Context) error {
						opts, err := parsePortalSubcommandArgs(c.Args().Slice(), true)
						if err != nil {
							return err
						}
						if opts.showHelp {
							return cli.ShowSubcommandHelp(c)
						}
						configPath := flagString(c, "config-path")
						if opts.configPathSet {
							configPath = opts.configPath
						}
						return portalAdd(
							os.Stdout,
							configPath,
							opts.name,
							opts.startURL,
							opts.region,
							opts.setDefault,
							isInteractive(c),
							Prompter{},
						)
					},
				},
				{
					Name:  "list",
					Usage: "List configured SSO portals and their local authentication status",
					Action: func(c *cli.Context) error {
						return portalList(os.Stdout, os.Stderr, flagString(c, "config-path"))
					},
				},
				{
					Name:      "use",
					Usage:     "Set the active SSO portal",
					ArgsUsage: "[name]",
					Action: func(c *cli.Context) error {
						return portalUse(
							os.Stdout,
							flagString(c, "config-path"),
							c.Args().First(),
							isInteractive(c),
							Prompter{},
						)
					},
				},
				{
					Name:      "show",
					Usage:     "Show details for a configured SSO portal",
					ArgsUsage: "[name]",
					Action: func(c *cli.Context) error {
						return portalShow(
							os.Stdout,
							flagString(c, "config-path"),
							c.Args().First(),
							flagString(c, "portal"),
						)
					},
				},
				{
					Name:            "edit",
					Usage:           "Edit a configured SSO portal",
					ArgsUsage:       "[name]",
					SkipFlagParsing: true,
					Flags:           configFlags,
					Action: func(c *cli.Context) error {
						opts, err := parsePortalSubcommandArgs(c.Args().Slice(), false)
						if err != nil {
							return err
						}
						if opts.showHelp {
							return cli.ShowSubcommandHelp(c)
						}
						configPath := flagString(c, "config-path")
						if opts.configPathSet {
							configPath = opts.configPath
						}
						return portalEdit(
							os.Stdout,
							configPath,
							opts.name,
							opts.startURL,
							opts.startURLSet,
							opts.region,
							opts.regionSet,
							isInteractive(c),
							Prompter{},
						)
					},
				},
				{
					Name:      "remove",
					Usage:     "Remove a configured SSO portal without deleting AWS credential profiles",
					ArgsUsage: "<name>",
					Action: func(c *cli.Context) error {
						return portalRemove(os.Stdout, flagString(c, "config-path"), c.Args().First())
					},
				},
			},
		},
		{
			Name:        "refresh",
			Usage:       "Refresh your previously used credentials.",
			Description: "Refreshes the short living credentials based on your last account and role.",
			Action: func(context *cli.Context) error {
				initializeLogger(context)
				portal, err := resolvePortalForCommand(context, false)
				if err != nil {
					return err
				}
				LoadRuntimeConfig(context.Bool("headless"))
				applyForceFlagForPortal(context.Bool("force"), portal, flagString(context, "config-path"))
				oidcApi, ssoApi := InitClients(portal.Region)
				return RefreshCredentialsForPortalWithOptions(
					oidcApi,
					ssoApi,
					Time{},
					portal,
					flagString(context, "profile"),
					flagString(context, "config-path"),
					context.Bool("persist"),
					isInteractive(context),
					Prompter{},
				)
			},
			Before: readConfigFile(yamlBackedFlags),
			Flags:  append(append([]cli.Flag{}, initialFlags...), portalFlag),
		},
		{
			Name:        "assume",
			Usage:       "Assume directly into an account and SSO role",
			Description: "Assume directly into an account and SSO role",
			Action: func(context *cli.Context) error {
				initializeLogger(context)
				portal, err := resolvePortalForCommand(context, false)
				if err != nil {
					return err
				}
				LoadRuntimeConfig(context.Bool("headless"))
				applyForceFlagForPortal(context.Bool("force"), portal, flagString(context, "config-path"))
				oidcApi, ssoApi := InitClients(portal.Region)
				AssumeDirectlyForPortal(
					oidcApi,
					ssoApi,
					Time{},
					portal,
					flagString(context, "account-id"),
					flagString(context, "role-name"),
					flagString(context, "profile"),
					flagString(context, "config-path"),
					context.Bool("persist"),
					context.Bool("quiet"),
				)
				return nil
			},
			Before: readConfigFile(assumeYamlFlags),
			Flags:  append(append([]cli.Flag{}, initialFlags...), assumeExtraFlags...),
		},
		{
			Name:            "console",
			Usage:           "Open the AWS Management Console in your web browser",
			ArgsUsage:       "[service]",
			SkipFlagParsing: true,
			Flags: []cli.Flag{
				&cli.StringFlag{
					Name:    "profile",
					Aliases: []string{"p"},
					Usage:   "AWS profile to use (defaults to AWS_PROFILE or the AWS SDK default credential chain)",
				},
				&cli.StringFlag{
					Name:    "region",
					Aliases: []string{"r"},
					Usage:   "set / override the AWS region",
				},
				&cli.BoolFlag{
					Name:  "print",
					Usage: "print the console URL instead of opening a browser",
				},
				&cli.BoolFlag{
					Name:  "logout",
					Usage: "open or print the AWS console logout URL",
				},
				&cli.BoolFlag{
					Name:  "headless",
					Usage: "print the console URL without opening it in a browser",
				},
				&cli.BoolFlag{
					Name:  "debug",
					Usage: "enables debug logging",
				},
			},
			Action: func(c *cli.Context) error {
				parsed, err := parseConsoleArgs(c.Args().Slice())
				if err != nil {
					return err
				}
				if parsed.showHelp {
					return cli.ShowSubcommandHelp(c)
				}

				debug := parsed.debug
				if !parsed.debugSet {
					debug = flagBool(c, "debug")
				}
				headless := parsed.headless
				if !parsed.headlessSet {
					headless = flagBool(c, "headless")
				}
				initializeLoggerWithOptions(debug, false)
				LoadRuntimeConfig(headless)

				region := parsed.region
				if !parsed.regionSet {
					region = flagString(c, "region")
				}
				profile := ""
				if parsed.profileSet {
					profile = parsed.profile
				} else if flagIsSet(c, "profile") {
					profile = flagString(c, "profile")
				}

				out := io.Writer(os.Stdout)
				if c.App != nil && c.App.Writer != nil {
					out = c.App.Writer
				}
				return OpenConsole(out, ConsoleOptions{
					Service:   parsed.service,
					Region:    region,
					Profile:   profile,
					PrintOnly: parsed.printOnly,
					Logout:    parsed.logout,
				}, OpenURLInBrowser)
			},
		},
	}

	return &cli.App{
		Name:                 "go-aws-sso",
		Usage:                "Retrieve short-living credentials via AWS SSO & SSOOIDC",
		EnableBashCompletion: true,
		Action: func(context *cli.Context) error {
			initializeLogger(context)

			if len(context.Args().Slice()) != 0 {
				fmt.Printf("Command not found: %s\n", context.Args().First())
				println("Try help or --help for usage")
				os.Exit(1)
			}

			interactive := isInteractive(context)
			portal, err := resolvePortalForCommand(context, interactive)
			if errors.Is(err, ErrNoPortalsConfigured) {
				if !interactive {
					return err
				}
				if err := ensureConfigFile(context); err != nil {
					return err
				}
				checkMandatoryFlags(context)
				portal, err = resolvePortalForCommand(context, false)
			}
			if err != nil {
				return err
			}

			configPath := flagString(context, "config-path")
			if interactive && portal.Name != "" {
				if cfg, cfgErr := ReadAppConfig(configPath); cfgErr == nil {
					portalNames := SortedPortalNames(cfg)
					if len(portalNames) > 1 {
						return runInteractivePortalFlow(
							cfg,
							portal,
							portalNames,
							Time{},
							flagString(context, "profile"),
							configPath,
							context.Bool("persist"),
							context.Bool("headless"),
							context.Bool("force"),
							Prompter{},
							InitClients,
						)
					}
				}
			}

			oidcApi, ssoApi := InitClients(portal.Region)
			applyForceFlagForPortal(context.Bool("force"), portal, configPath)
			startForPortal(
				oidcApi,
				ssoApi,
				Time{},
				portal,
				flagString(context, "profile"),
				configPath,
				context.Bool("persist"),
				context.Bool("headless"),
				Prompter{},
			)
			return nil
		},
		Flags: append([]cli.Flag{
			&cli.StringFlag{
				Name:  "config-path",
				Usage: "path to the YAML config file (defaults to the OS user config directory/go-aws-sso/config.yml)",
			},
			portalFlag,
		}, initialFlags...),
		Commands: commands,
		Before:   readConfigFile(yamlBackedFlags),
		Version:  version,
	}
}

type portalCommandArgs struct {
	name          string
	startURL      string
	startURLSet   bool
	region        string
	regionSet     bool
	configPath    string
	configPathSet bool
	setDefault    bool
	showHelp      bool
}

// parsePortalSubcommandArgs parses portal add/edit flags in any position relative
// to the optional portal name so flags after <name> are not ignored by Go's flag package.
func parsePortalSubcommandArgs(rawArgs []string, allowDefault bool) (portalCommandArgs, error) {
	var parsed portalCommandArgs
	var positionals []string
	parseFlags := true

	for i := 0; i < len(rawArgs); i++ {
		arg := rawArgs[i]
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if !parseFlags || !strings.HasPrefix(arg, "-") || arg == "-" {
			positionals = append(positionals, arg)
			continue
		}

		flagName, flagVal, hasEq := strings.Cut(arg, "=")
		nextValue := func() (string, error) {
			if hasEq {
				return flagVal, nil
			}
			if i+1 >= len(rawArgs) {
				return "", fmt.Errorf("flag %s requires a value", flagName)
			}
			i++
			return rawArgs[i], nil
		}

		switch flagName {
		case "-h", "--help":
			if hasEq {
				return portalCommandArgs{}, fmt.Errorf("flag %s does not take a value", flagName)
			}
			parsed.showHelp = true
			return parsed, nil
		case "--start-url", "-u":
			val, err := nextValue()
			if err != nil {
				return portalCommandArgs{}, err
			}
			parsed.startURL = val
			parsed.startURLSet = true
		case "--region", "-r":
			val, err := nextValue()
			if err != nil {
				return portalCommandArgs{}, err
			}
			parsed.region = val
			parsed.regionSet = true
		case "--config-path":
			val, err := nextValue()
			if err != nil {
				return portalCommandArgs{}, err
			}
			parsed.configPath = val
			parsed.configPathSet = true
		case "--default":
			if !allowDefault {
				return portalCommandArgs{}, fmt.Errorf("unknown flag: %s", flagName)
			}
			if hasEq {
				val, err := strconv.ParseBool(flagVal)
				if err != nil {
					return portalCommandArgs{}, fmt.Errorf("invalid boolean value %q for flag %s", flagVal, flagName)
				}
				parsed.setDefault = val
			} else {
				parsed.setDefault = true
			}
		default:
			return portalCommandArgs{}, fmt.Errorf("unknown flag: %s", flagName)
		}
	}

	if len(positionals) > 1 {
		return portalCommandArgs{}, fmt.Errorf("unexpected extra argument(s): %s (expected at most 1 portal name)", strings.Join(positionals[1:], ", "))
	}
	if len(positionals) == 1 {
		parsed.name = positionals[0]
	}
	return parsed, nil
}

type consoleCommandArgs struct {
	service     string
	profile     string
	profileSet  bool
	region      string
	regionSet   bool
	printOnly   bool
	logout      bool
	headless    bool
	headlessSet bool
	debug       bool
	debugSet    bool
	showHelp    bool
}

// parseConsoleArgs parses console flags in any position relative to the optional
// service argument so invocations like "go-aws-sso console ec2 --print" work.
func parseConsoleArgs(rawArgs []string) (consoleCommandArgs, error) {
	var parsed consoleCommandArgs
	var positionals []string
	parseFlags := true

	for i := 0; i < len(rawArgs); i++ {
		arg := rawArgs[i]
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if !parseFlags || !strings.HasPrefix(arg, "-") || arg == "-" {
			positionals = append(positionals, arg)
			continue
		}

		flagName, flagVal, hasEq := strings.Cut(arg, "=")
		nextValue := func() (string, error) {
			if hasEq {
				return flagVal, nil
			}
			if i+1 >= len(rawArgs) {
				return "", fmt.Errorf("flag %s requires a value", flagName)
			}
			i++
			return rawArgs[i], nil
		}
		parseBoolFlag := func() (bool, error) {
			if !hasEq {
				return true, nil
			}
			val, err := strconv.ParseBool(flagVal)
			if err != nil {
				return false, fmt.Errorf("invalid boolean value %q for flag %s", flagVal, flagName)
			}
			return val, nil
		}

		switch flagName {
		case "-h", "--help":
			if hasEq {
				return consoleCommandArgs{}, fmt.Errorf("flag %s does not take a value", flagName)
			}
			parsed.showHelp = true
			return parsed, nil
		case "--profile", "-p":
			val, err := nextValue()
			if err != nil {
				return consoleCommandArgs{}, err
			}
			parsed.profile = val
			parsed.profileSet = true
		case "--region", "-r":
			val, err := nextValue()
			if err != nil {
				return consoleCommandArgs{}, err
			}
			parsed.region = val
			parsed.regionSet = true
		case "--print":
			val, err := parseBoolFlag()
			if err != nil {
				return consoleCommandArgs{}, err
			}
			parsed.printOnly = val
		case "--logout":
			val, err := parseBoolFlag()
			if err != nil {
				return consoleCommandArgs{}, err
			}
			parsed.logout = val
		case "--headless":
			val, err := parseBoolFlag()
			if err != nil {
				return consoleCommandArgs{}, err
			}
			parsed.headless = val
			parsed.headlessSet = true
		case "--debug":
			val, err := parseBoolFlag()
			if err != nil {
				return consoleCommandArgs{}, err
			}
			parsed.debug = val
			parsed.debugSet = true
		default:
			return consoleCommandArgs{}, fmt.Errorf("unknown flag: %s", flagName)
		}
	}

	if len(positionals) > 1 {
		return consoleCommandArgs{}, fmt.Errorf("unexpected extra argument(s): %s (expected at most 1 service name)", strings.Join(positionals[1:], ", "))
	}
	if len(positionals) == 1 {
		parsed.service = positionals[0]
	}
	return parsed, nil
}

func flagIsSet(c *cli.Context, name string) bool {
	if c == nil {
		return false
	}
	for _, ctx := range c.Lineage() {
		if ctx.IsSet(name) {
			return true
		}
	}
	return false
}

func flagString(c *cli.Context, name string) string {
	if c == nil {
		return ""
	}
	for _, ctx := range c.Lineage() {
		if ctx.IsSet(name) {
			return ctx.String(name)
		}
	}
	return c.String(name)
}

func flagBool(c *cli.Context, name string) bool {
	if c == nil {
		return false
	}
	for _, ctx := range c.Lineage() {
		if ctx.IsSet(name) {
			return ctx.Bool(name)
		}
	}
	return false
}

func isInteractive(c *cli.Context) bool {
	if c != nil && c.Bool("quiet") {
		return false
	}
	return stdinIsTerminal() && stdoutIsTerminal()
}

func resolvePortalForCommand(c *cli.Context, interactive bool) (PortalContext, error) {
	return resolvePortalForCommandWithPrompter(c, interactive, Prompter{})
}

func loadValidatedConfig(configPath string) (AppConfig, error) {
	cfg, err := ReadAppConfig(configPath)
	if err != nil {
		return AppConfig{}, err
	}
	if err := ValidateAppConfig(cfg); err != nil {
		return AppConfig{}, err
	}
	return cfg, nil
}

func resolvePortalForCommandWithPrompter(c *cli.Context, interactive bool, prompter Prompt) (PortalContext, error) {
	configPath := flagString(c, "config-path")
	cfg, err := loadValidatedConfig(configPath)
	if err != nil {
		return PortalContext{}, err
	}

	opts := PortalResolveOptions{
		ExplicitPortal:   flagString(c, "portal"),
		StartURLOverride: flagString(c, "start-url"),
		RegionOverride:   flagString(c, "region"),
		ConfigPath:       configPath,
		Interactive:      interactive,
	}

	portal, err := ResolvePortal(cfg, opts)
	if errors.Is(err, ErrPortalSelectionRequired) {
		names := SortedPortalNames(cfg)
		if interactive {
			selected, selectErr := selectPortal(names, prompter)
			if selectErr != nil {
				return PortalContext{}, selectErr
			}
			opts.ExplicitPortal = selected
			// One-off interactive fallback intentionally does not persist .active-portal.
			return ResolvePortal(cfg, opts)
		}
		return PortalContext{}, fmt.Errorf("%w: available portals are [%s]; pass --portal <name> or run 'go-aws-sso portal use <name>'", err, strings.Join(names, ", "))
	}
	return portal, err
}

func selectPortal(names []string, prompter Prompt) (string, error) {
	idx, _ := prompter.Select("Select an SSO portal", names, func(input string, index int) bool {
		return fuzzy.MatchFold(input, names[index])
	})
	if idx < 0 || idx >= len(names) {
		return "", fmt.Errorf("invalid portal selection index %d", idx)
	}
	return names[idx], nil
}

func promptForRegion(prompter Prompt) string {
	_, region := prompter.Select("Select your AWS Region. Hint: FuzzySearch supported", AwsRegions, func(input string, index int) bool {
		return fuzzy.MatchFold(input, AwsRegions[index])
	})
	return region
}

func resolvePortalAddInputs(name, startURL, region, defaultRegion string, interactive bool, prompter Prompt) (string, string, error) {
	if strings.TrimSpace(startURL) == "" {
		if !interactive {
			return "", "", fmt.Errorf("--start-url is required when adding portal %q non-interactively", name)
		}
		startURL = strings.TrimSpace(prompter.Prompt("SSO Start URL", ""))
	}
	if strings.TrimSpace(region) == "" {
		if interactive {
			region = promptForRegion(prompter)
		} else if strings.TrimSpace(defaultRegion) != "" {
			region = defaultRegion
		} else {
			return "", "", fmt.Errorf("--region is required when adding portal %q non-interactively", name)
		}
	}
	return startURL, region, nil
}

func portalAdd(out io.Writer, configPath, name, startURL, region string, setDefault, interactive bool, prompter Prompt) error {
	cfg, err := loadValidatedConfig(configPath)
	if err != nil {
		return err
	}

	if name == "" {
		if !interactive {
			return errors.New("portal name is required (usage: go-aws-sso portal add <name> --start-url <url> --region <region>)")
		}
		name = strings.TrimSpace(prompter.Prompt("Portal name", ""))
	}
	if err := ValidatePortalName(name); err != nil {
		return err
	}
	if _, exists := cfg.Portals[name]; exists {
		return fmt.Errorf("portal %q already exists", name)
	}

	startURL, region, err = resolvePortalAddInputs(name, startURL, region, cfg.Region, interactive, prompter)
	if err != nil {
		return err
	}

	if err := AddPortal(&cfg, name, startURL, region); err != nil {
		return err
	}
	if setDefault {
		cfg.DefaultPortal = name
	}
	if err := ValidateAppConfig(cfg); err != nil {
		return err
	}
	if err := WriteAppConfig(configPath, cfg); err != nil {
		return err
	}
	fmt.Fprintf(out, "Added portal %q (%s)\n", name, region)
	return nil
}

func portalList(out, errOut io.Writer, configPath string) error {
	cfg, err := loadValidatedConfig(configPath)
	if err != nil {
		return err
	}

	if len(cfg.Portals) == 0 {
		if strings.TrimSpace(cfg.StartUrl) == "" {
			fmt.Fprintln(out, "No portals configured.")
			return nil
		}
		w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "  PORTAL\tREGION\tAUTHENTICATION")
		fmt.Fprintf(w, "* default\t%s\t%s\n", cfg.Region, CacheAuthStatus(cfg.StartUrl, cfg.Region, configPath))
		return w.Flush()
	}

	active, err := ReadActivePortal(configPath)
	if err != nil {
		return err
	}
	marked := ""
	if active != "" {
		if _, ok := cfg.Portals[active]; ok {
			marked = active
		} else if errOut != nil {
			fmt.Fprintf(errOut, "Warning: active portal %q is not defined in config; run 'go-aws-sso portal use <name>' to update it.\n", active)
		}
	} else if cfg.DefaultPortal != "" {
		marked = cfg.DefaultPortal
	}

	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "  PORTAL\tREGION\tAUTHENTICATION")
	for _, name := range SortedPortalNames(cfg) {
		p := cfg.Portals[name]
		region := p.Region
		if region == "" {
			region = cfg.Region
		}
		marker := " "
		if name == marked {
			marker = "*"
		}
		fmt.Fprintf(w, "%s %s\t%s\t%s\n", marker, name, region, CacheAuthStatus(p.StartURL, region, configPath))
	}
	return w.Flush()
}

func portalUse(out io.Writer, configPath, name string, interactive bool, prompter Prompt) error {
	cfg, err := loadValidatedConfig(configPath)
	if err != nil {
		return err
	}
	if len(cfg.Portals) == 0 {
		return fmt.Errorf("%w: add one with 'go-aws-sso portal add <name>'", ErrNoPortalsConfigured)
	}

	names := SortedPortalNames(cfg)
	if name == "" {
		if !interactive {
			return fmt.Errorf("%w: available portals are [%s]; pass a portal name to 'go-aws-sso portal use <name>'", ErrPortalSelectionRequired, strings.Join(names, ", "))
		}
		selected, selectErr := selectPortal(names, prompter)
		if selectErr != nil {
			return selectErr
		}
		name = selected
	}

	if err := ValidatePortalName(name); err != nil {
		return err
	}
	if _, ok := cfg.Portals[name]; !ok {
		return fmt.Errorf("portal %q: %w (available portals: [%s])", name, ErrPortalNotFound, strings.Join(names, ", "))
	}
	if err := WriteActivePortal(configPath, name); err != nil {
		return err
	}
	fmt.Fprintf(out, "Switched active portal to %q\n", name)
	return nil
}

func portalShow(out io.Writer, configPath, name, explicitPortal string) error {
	cfg, err := loadValidatedConfig(configPath)
	if err != nil {
		return err
	}

	var portal PortalContext
	if name != "" {
		if err := ValidatePortalName(name); err != nil {
			return err
		}
		p, ok := cfg.Portals[name]
		if !ok {
			return fmt.Errorf("portal %q: %w", name, ErrPortalNotFound)
		}
		region := p.Region
		if region == "" {
			region = cfg.Region
		}
		portal = PortalContext{
			Name:     name,
			StartURL: p.StartURL,
			Region:   region,
		}
	} else {
		portal, err = ResolvePortal(cfg, PortalResolveOptions{
			ExplicitPortal: explicitPortal,
			ConfigPath:     configPath,
			Interactive:    false,
		})
		if errors.Is(err, ErrPortalSelectionRequired) {
			names := SortedPortalNames(cfg)
			return fmt.Errorf("%w: available portals are [%s]; pass a portal name or --portal <name>", err, strings.Join(names, ", "))
		}
		if err != nil {
			return err
		}
	}

	active, err := ReadActivePortal(configPath)
	if err != nil {
		return err
	}
	isDefault := portal.Name != "" && cfg.DefaultPortal == portal.Name
	isActive := portal.Name != "" && active == portal.Name
	cachePath := PortalCacheFileDestination(portal.StartURL, portal.Region, "access-token")
	authStatus := CacheAuthStatus(portal.StartURL, portal.Region, configPath)

	displayName := portal.Name
	if displayName == "" {
		displayName = "(legacy)"
	}

	fmt.Fprintf(out, "Portal:         %s\n", displayName)
	fmt.Fprintf(out, "Start URL:      %s\n", portal.StartURL)
	fmt.Fprintf(out, "Region:         %s\n", portal.Region)
	fmt.Fprintf(out, "Default:        %t\n", isDefault)
	fmt.Fprintf(out, "Active:         %t\n", isActive)
	fmt.Fprintf(out, "Cache path:     %s\n", cachePath)
	fmt.Fprintf(out, "Authentication: %s\n", authStatus)
	return nil
}

func selectExistingPortalName(cfg AppConfig, name string, interactive bool, prompter Prompt, usage string) (string, error) {
	if name != "" {
		return name, nil
	}
	if !interactive {
		return "", errors.New(usage)
	}
	return selectPortal(SortedPortalNames(cfg), prompter)
}

func portalEdit(out io.Writer, configPath, name, startURL string, startURLSet bool, region string, regionSet, interactive bool, prompter Prompt) error {
	cfg, err := loadValidatedConfig(configPath)
	if err != nil {
		return err
	}
	if len(cfg.Portals) == 0 {
		return ErrNoPortalsConfigured
	}

	name, err = selectExistingPortalName(cfg, name, interactive, prompter, "portal name is required (usage: go-aws-sso portal edit <name>)")
	if err != nil {
		return err
	}
	if err := ValidatePortalName(name); err != nil {
		return err
	}
	existing, ok := cfg.Portals[name]
	if !ok {
		return fmt.Errorf("portal %q: %w", name, ErrPortalNotFound)
	}

	newStartURL := existing.StartURL
	if startURLSet {
		newStartURL = startURL
	} else if interactive {
		newStartURL = prompter.Prompt("SSO Start URL", existing.StartURL)
	}

	newRegion := existing.Region
	if regionSet {
		newRegion = region
	} else if interactive {
		newRegion = promptForRegion(prompter)
	}

	if err := EditPortal(&cfg, name, newStartURL, newRegion); err != nil {
		return err
	}
	if err := ValidateAppConfig(cfg); err != nil {
		return err
	}
	if err := WriteAppConfig(configPath, cfg); err != nil {
		return err
	}
	fmt.Fprintf(out, "Updated portal %q\n", name)
	return nil
}

func portalRemove(out io.Writer, configPath, name string) error {
	if name == "" {
		return errors.New("portal name is required (usage: go-aws-sso portal remove <name>)")
	}
	cfg, err := loadValidatedConfig(configPath)
	if err != nil {
		return err
	}

	removedDefault, err := RemovePortal(&cfg, name)
	if err != nil {
		return err
	}
	active, err := ReadActivePortal(configPath)
	if err != nil {
		return err
	}
	if err := WriteAppConfig(configPath, cfg); err != nil {
		return err
	}
	if active == name {
		if err := ClearActivePortal(configPath); err != nil {
			return err
		}
		fmt.Fprintf(out, "Cleared active portal state because %q was removed.\n", name)
	}
	if removedDefault {
		fmt.Fprintf(out, "Cleared default-portal because %q was removed.\n", name)
	}
	fmt.Fprintf(out, "Removed portal %q (existing AWS credential profiles were not modified).\n", name)
	return nil
}

func readConfigFile(flags []cli.Flag) cli.BeforeFunc {
	return func(context *cli.Context) error {
		inputSource, err := altsrc.NewYamlSourceFromFile(ConfigFilePath(context.String("config-path")))
		if err != nil {
			if strings.Contains(err.Error(), "because it does not exist.") {
				return nil
			}
			return fmt.Errorf("Unable to create input source: inner error: \n'%v'", err.Error())
		}
		return altsrc.ApplyInputSourceValues(context, inputSource, flags)
	}
}

func ensureConfigFile(context *cli.Context) error {
	if context.String("config-path") == "" {
		return nil
	}
	configPath := ConfigFilePath(context.String("config-path"))
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		if err := GenerateConfigAction(context); err != nil {
			return err
		}
		config := ReadConfig(configPath)
		if err := context.Set("start-url", config.StartUrl); err != nil {
			return err
		}
		return context.Set("region", config.Region)
	} else if err != nil {
		return fmt.Errorf("unable to access config file %q: %w", configPath, err)
	}
	return nil
}

func start(oidcClient ssooidciface.SSOOIDCAPI, ssoClient ssoiface.SSOAPI, context *cli.Context, promptSelector Prompt) {
	portal := PortalContext{
		Name:     flagString(context, "portal"),
		StartURL: flagString(context, "start-url"),
		Region:   flagString(context, "region"),
	}
	startForPortal(
		oidcClient,
		ssoClient,
		Time{},
		portal,
		flagString(context, "profile"),
		flagString(context, "config-path"),
		context.Bool("persist"),
		context.Bool("headless"),
		promptSelector,
	)
}

type portalSession struct {
	oidcClient ssooidciface.SSOOIDCAPI
	ssoClient  ssoiface.SSOAPI
	clientInfo *ClientInformation
}

func runInteractivePortalFlow(
	cfg AppConfig,
	initialPortal PortalContext,
	portalNames []string,
	timer Timer,
	profile string,
	configPath string,
	persist bool,
	headless bool,
	force bool,
	promptSelector Prompt,
	initClients func(region string) (ssooidciface.SSOOIDCAPI, ssoiface.SSOAPI),
) error {
	LoadRuntimeConfig(headless)
	applyForceFlagForPortal(force, initialPortal, configPath)

	fmt.Println("Hint: fuzzy search supported. Enter #{Int} to select directly. Tab to switch portal.")

	sessions := make(map[string]*portalSession, len(portalNames))
	currentPortal := initialPortal
	switched := false

	for {
		if switched && stdoutIsTerminal() {
			// SelectOrSwitchPortal clears selector lines and leaves cursor below Portal:, so clear only Portal:.
			fmt.Print("\r\033[1A\033[2K")
		}

		sess := sessions[currentPortal.Name]
		if sess == nil {
			oidcClient, ssoClient := initClients(currentPortal.Region)
			clientInfo := ProcessClientInformationForPortal(oidcClient, timer, currentPortal.StartURL, currentPortal.Region, configPath)
			sess = &portalSession{
				oidcClient: oidcClient,
				ssoClient:  ssoClient,
				clientInfo: clientInfo,
			}
			sessions[currentPortal.Name] = sess
		}

		accountInfo, awsErr, switchPortal := RetrieveAccountInfoWithPortalSwitch(*sess.clientInfo, sess.ssoClient, promptSelector, portalNames, currentPortal.Name)
		if awsErr != nil {
			if awsErr.StatusCode() == 401 { // unauthorized
				err := RemovePortalTokenCache(currentPortal.StartURL, currentPortal.Region, configPath)
				check(err)
				sess.clientInfo = ProcessClientInformationForPortal(sess.oidcClient, timer, currentPortal.StartURL, currentPortal.Region, configPath)
				accountInfo, awsErr, switchPortal = RetrieveAccountInfoWithPortalSwitch(*sess.clientInfo, sess.ssoClient, promptSelector, portalNames, currentPortal.Name)
				check(awsErr)
			} else {
				check(awsErr)
			}
		}

		if switchPortal {
			nextName := NextPortalName(portalNames, currentPortal.Name)
			nextPortal, err := ResolvePortal(cfg, PortalResolveOptions{
				ExplicitPortal: nextName,
				ConfigPath:     configPath,
			})
			if err != nil {
				return err
			}
			currentPortal = nextPortal
			switched = true
			continue
		}

		completePortalLogin(sess.oidcClient, sess.ssoClient, timer, currentPortal, sess.clientInfo, accountInfo, profile, configPath, persist, promptSelector)
		return nil
	}
}

func startForPortal(oidcClient ssooidciface.SSOOIDCAPI, ssoClient ssoiface.SSOAPI, timer Timer, portal PortalContext, profile, configPath string, persist, headless bool, promptSelector Prompt) {
	LoadRuntimeConfig(headless)
	clientInformation := ProcessClientInformationForPortal(oidcClient, timer, portal.StartURL, portal.Region, configPath)

	accountInfo, awsErr := RetrieveAccountInfo(*clientInformation, ssoClient, promptSelector)
	if awsErr != nil {
		if awsErr.StatusCode() == 401 { // unauthorized
			clientInformation, accountInfo = retryWithNewPortalClientCreds(oidcClient, ssoClient, timer, portal, configPath, promptSelector)
		} else {
			check(awsErr)
		}
	}
	completePortalLogin(oidcClient, ssoClient, timer, portal, clientInformation, accountInfo, profile, configPath, persist, promptSelector)
}

func completePortalLogin(oidcClient ssooidciface.SSOOIDCAPI, ssoClient ssoiface.SSOAPI, timer Timer, portal PortalContext, clientInformation *ClientInformation, accountInfo *sso.AccountInfo, profile, configPath string, persist bool, promptSelector Prompt) {
	roleInfo, roleErr := RetrieveRoleInfo(accountInfo, *clientInformation, ssoClient, promptSelector)
	if roleErr != nil {
		check(roleErr)
	}
	SaveUsageInformationForPortal(portal, configPath, *accountInfo.AccountId, *accountInfo.AccountName, *roleInfo.RoleName)

	rci := &sso.GetRoleCredentialsInput{AccountId: accountInfo.AccountId, RoleName: roleInfo.RoleName, AccessToken: &clientInformation.AccessToken}
	roleCredentials, err := ssoClient.GetRoleCredentials(rci)
	if err != nil {
		var reqErr awserr.RequestFailure
		if errors.As(err, &reqErr) && reqErr.StatusCode() == 401 { // unauthorized
			if rmErr := RemovePortalTokenCache(portal.StartURL, portal.Region, configPath); rmErr != nil {
				check(rmErr)
			}
			clientInformation = ProcessClientInformationForPortal(oidcClient, timer, portal.StartURL, portal.Region, configPath)
			rci.AccessToken = &clientInformation.AccessToken
			roleCredentials, err = ssoClient.GetRoleCredentials(rci)
		}
		check(err)
	}

	if persist {
		template := ProcessPersistedCredentialsTemplate(roleCredentials, portal.Region)
		WriteAWSCredentialsFile(&template, profile)
		zap.S().Infof("Credentials expire at: %s\n", time.Unix(*roleCredentials.RoleCredentials.Expiration/1000, 0))
	} else {
		command := ProcessCredentialProcessTemplateWithPortal(profile, *roleInfo.RoleName, *accountInfo.AccountId, configPath, portal.Name, portal.StartURL, portal.Region, true)
		template := CredentialsFileTemplate{
			CredentialProcess: command,
			Region:            portal.Region,
		}
		WriteAWSCredentialsFile(&template, profile)
	}
}

func retryWithNewPortalClientCreds(oidcClient ssooidciface.SSOOIDCAPI, ssoClient ssoiface.SSOAPI, timer Timer, portal PortalContext, configPath string, promptSelector Prompt) (*ClientInformation, *sso.AccountInfo) {
	err := RemovePortalTokenCache(portal.StartURL, portal.Region, configPath)
	check(err)
	clientInformation := ProcessClientInformationForPortal(oidcClient, timer, portal.StartURL, portal.Region, configPath)
	accountInfo, awsErr := RetrieveAccountInfo(*clientInformation, ssoClient, promptSelector)
	check(awsErr)
	return clientInformation, accountInfo
}

func check(err error) {
	if err != nil {
		zap.S().Fatalf("Something went wrong: %q", err)
	}
}

func checkMandatoryFlags(context *cli.Context) {
	zap.S().Debug("Checking mandatory flags")
	if context.String("start-url") == "" || context.String("region") == "" {
		zap.S().Warn("No Start URL given. Please set it now.")
		err := GenerateConfigAction(context)
		check(err)
		appConfig := ReadConfig(ConfigFilePath(context.String("config-path")))
		err = context.Set("start-url", appConfig.StartUrl)
		check(err)
		err = context.Set("region", appConfig.Region)
		check(err)
	}
}

func applyForceFlag(context *cli.Context) {
	portal := PortalContext{
		Name:     flagString(context, "portal"),
		StartURL: flagString(context, "start-url"),
		Region:   flagString(context, "region"),
	}
	applyForceFlagForPortal(context.Bool("force"), portal, flagString(context, "config-path"))
}

func applyForceFlagForPortal(force bool, portal PortalContext, configPath string) {
	if !force {
		return
	}
	if err := RemovePortalTokenCache(portal.StartURL, portal.Region, configPath); err != nil {
		zap.S().Warnf("Failed to remove temporary access token: %v", err)
	} else {
		display := portal.Name
		if display == "" {
			display = portal.StartURL
		}
		zap.S().Infof("Removed temporary access token for portal %s", display)
	}
	lockPath := PortalLockFilePath(portal.StartURL, portal.Region)
	if err := os.Remove(lockPath); err != nil {
		zap.S().Debugf("Nothing to do, no temporary lock file found")
	} else {
		zap.S().Infof("Removed temporary lock file")
	}
}

func initializeLogger(context *cli.Context) {
	initializeLoggerWithOptions(context.Bool("debug"), context.Bool("quiet"))
}

func initializeLoggerWithOptions(debug, quiet bool) {
	config := zap.NewProductionEncoderConfig()
	config.EncodeTime = zapcore.TimeEncoderOfLayout("2006-01-02 15:04:05")

	config.ConsoleSeparator = " "
	config.EncodeLevel = zapcore.CapitalColorLevelEncoder
	logLevel := zapcore.InfoLevel

	stdErr := zapcore.Lock(os.Stderr)
	encoder := zapcore.NewConsoleEncoder(config)

	if quiet {
		core := zapcore.NewCore(encoder, stdErr, zapcore.ErrorLevel)
		logger := zap.New(core, zap.ErrorOutput(stdErr))
		zap.ReplaceGlobals(logger)
		return
	}

	stdOut := zapcore.Lock(os.Stdout)

	var options []zap.Option
	if debug {
		logLevel = zapcore.DebugLevel
		config.EncodeCaller = zapcore.ShortCallerEncoder
		config.CallerKey = "callerKey"
		encoder = zapcore.NewConsoleEncoder(config)
		options = append(options, zap.WithCaller(true))
		options = append(options, zap.AddStacktrace(zap.ErrorLevel))
	}

	infoLevel := zap.LevelEnablerFunc(func(lvl zapcore.Level) bool {
		return lvl >= logLevel && lvl <= zapcore.ErrorLevel
	})

	errorFatalLevel := zap.LevelEnablerFunc(func(lvl zapcore.Level) bool {
		return lvl == zapcore.ErrorLevel || lvl == zapcore.FatalLevel
	})

	core := zapcore.NewTee(
		zapcore.NewCore(encoder, stdOut, infoLevel),
		zapcore.NewCore(encoder, stdErr, errorFatalLevel))
	logger := zap.New(core, options...)
	zap.ReplaceGlobals(logger)

	zap.S().Debug("Debug logging enabled")
}
