# go-aws-sso

Make working with AWS SSO on local machines an ease.

## What is it about?

* Choose and retrieve short-living role credentials from all of your SSO available accounts and roles
* No nasty manual copy and pasting of credentials

### But... why? 🤔

* You have one go-to binary
* No external dependencies (e.g. a python runtime)
* Forget about dealing with different profiles and role names, just choose them directly!

## Features

* Choose your desired account and role interactively
* Choose your account and role via flags from command line
* Utilize AWSs `credential_process` to avoid storing credentials locally
  * Locks concurrent calls to `credential_process` to no DDoS your Browser (this behaviour occurs from time to time when using e.g. the k8s plugin for IntelliJ)
* Refresh credentials based on your previously chosen account and role (if you've chosen to persist your credentials)
* Store your Start-URL and region, or manage multiple SSO portals in a single config file
* Isolate authentication tokens, lock files, and `last-usage` state per portal
* Set different profiles for your different accounts

## Getting Started

### Installation

- via homebrew
    - `brew install --cask theurichde/go-aws-sso/go-aws-sso`
- Download your according target platform binary from
  the [releases page](https://github.com/theurichde/go-aws-sso/releases)
- Compile from source with `go build -v ./cmd/go-aws-sso`
- use `go install github.com/theurichde/go-aws-sso/cmd/go-aws-sso@main`
    * Maybe you want to make sure your GOBIN is in your PATH 😉

### Usage

#### Interactively Assume a Role

* Just execute `go-aws-sso`
    * When you run `go-aws-sso` the first time, you will be prompted for your SSO Start URL and your region
    * A config file (located at  `$HOME/$CONFIG_DIR/go-aws-sso/config.yml`) will be written with your values
* ❔ Verify your client request if necessary
* ✅ Choose the account you want the roles to be displayed
* ✅ Choose a role
    * in case there is only one role available this role is taken as default
* 🥳 Tadaa 🥳
    * `credentials_process` is written to `~/.aws/credentials` and fetches fresh credentials every time something calls
      AWS (implementing a proper credentials caching mechanism is up to the calling program)
    * if you've added the flag `--persist`: short living credentials are written to `~/.aws/credentials`

#### Directly Assume a Role From Command Line

```
$ ./go-aws-sso help assume
NAME:
   go-aws-sso assume - Assume directly into an account and SSO role

USAGE:
   go-aws-sso assume [command options] [arguments...]

DESCRIPTION:
   Assume directly into an account and SSO role

OPTIONS:
   --start-url value, -u value     set / override the SSO login start-url. (Example: https://my-login.awsapps.com/start#/)
   --region value, -r value        set / override the AWS region
   --profile value, -p value       the profile name you want to set in your ~/.aws/credentials file (default: "default")
   --persist                       whether or not you want to write your short-living credentials to ~/.aws/credentials (default: false)
   --force                         removes the temporary access token and forces the retrieval of a new token (default: false)
   --debug                         enables debug logging (default: false)
   --headless                      show the verification URL without opening it in a browser (default: false)
   --portal value                  select or override the configured SSO portal for this invocation
   --role-name value, -n value     The role name you want to assume
   --account-id value, -a value    The account id where your role lives in
   --quiet, -q                     disables logger output (default: false)
   --help, -h                      show help
```

* Execute `go-aws-sso assume --account-id YOUR_ID --role-name YOUR_ROLE_NAME`
* Optionally: Set / override your portal (`--portal NAME`), start url, and region via flag

### Refresh Credentials

Refreshing credentials is only useful, if you persist your credentials (SecretAccessKey etc.) in your `~/.aws/credentials` file. Refresh state (`last-usage`) is isolated per portal, so switching portals refreshes each portal's own last account and role (falling back to the legacy `last-usage` file if the portal-scoped file does not exist yet).

```
$ go-aws-sso help refresh
NAME:
   go-aws-sso refresh - Refresh your previously used credentials.

USAGE:
   go-aws-sso refresh [command options] [arguments...]

DESCRIPTION:
   Refreshes the short living credentials based on your last account and role.

OPTIONS:
   --start-url value, -u value  set / override the SSO login start-url. (Example: https://my-login.awsapps.com/start#/)
   --region value, -r value     set / override the AWS region
   --profile value, -p value    the profile name you want to set in your ~/.aws/credentials file (default: "default")
   --persist                    whether or not you want to write your short-living credentials to ~/.aws/credentials (default: false)
   --force                      removes the temporary access token and forces the retrieval of a new token (default: false)
   --debug                      enables debug logging (default: false)
   --headless                   show the verification URL without opening it in a browser (default: false)
   --portal value               select or override the configured SSO portal for this invocation
   --help, -h                   show help
```

### Open AWS Management Console

Open a federated AWS Management Console session in your web browser using your active AWS credentials (`credential_process`, persisted credentials, `AWS_PROFILE`, or `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`/`AWS_SESSION_TOKEN`). GovCloud regions (`us-gov-*`) automatically use GovCloud federation endpoints.

```bash
# Open the default AWS Console home page
go-aws-sso console

# Open a specific service console (flags can appear before or after the service)
go-aws-sso console ec2

# Use a specific AWS profile and region override
go-aws-sso console s3 --profile my-profile --region us-west-2

# Print the console URL instead of opening a browser
go-aws-sso console ec2 --print

# Open or print the AWS console logout URL (works without credentials)
go-aws-sso console --logout
go-aws-sso console --logout --print
```

### Multi-Portal Support

Define multiple named SSO portals in a single YAML configuration file (defaults to `go-aws-sso/config.yml` inside the OS user config directory):

```yaml
region: "eu-central-1" # optional fallback when a portal omits region
default-portal: "portal-a"
portals:
  portal-a:
    start-url: "https://portal-a.awsapps.com/start"
    region: "eu-central-1" # optional per-portal override
  portal-b:
    start-url: "https://portal-b.awsapps.com/start"
    region: "us-east-1"
```

#### Managing Portals

```bash
# Add a portal (add --default to set it as default-portal)
go-aws-sso portal add portal-a --start-url https://portal-a.awsapps.com/start --region eu-central-1 --default
go-aws-sso portal add portal-b --start-url https://portal-b.awsapps.com/start --region us-east-1

# List configured portals and their local authentication status
go-aws-sso portal list

# Switch the active portal (persists in .active-portal next to the config file)
go-aws-sso portal use portal-b

# Omit the name to choose interactively
go-aws-sso portal use

# Inspect, update, or remove a portal (remove does not delete AWS credential profiles)
go-aws-sso portal show portal-a
go-aws-sso portal edit portal-a --region eu-west-1
go-aws-sso portal remove portal-b
```

#### Active Portal, Default Portal, and `--portal` Override

Portal selection follows this precedence order:

1. Explicit `--portal <name>` flag (one-off override without changing the active portal)
2. Persisted active portal set by `go-aws-sso portal use` (stored in `.active-portal` alongside the config file)
3. Configured `default-portal` in YAML
4. The sole portal when only one is defined under `portals:`
5. Legacy top-level `start-url` / `region` single-portal configuration

`--portal` can be passed globally before a subcommand or on `assume` / `refresh`:

```bash
go-aws-sso --portal portal-b assume --account-id YOUR_ID --role-name YOUR_ROLE_NAME --profile portal-b-dev
go-aws-sso --portal portal-a refresh --profile portal-a-dev --persist
```

#### Cache Isolation, Locking, and `credential_process`

* **Authentication cache isolation:** Portal-scoped cache files in `~/.aws/sso/cache/` are keyed by the SHA-256 hash of the portal's `(start-url, region)` (`go-aws-sso-<hash>.json` for tokens and `go-aws-sso-last-usage-<hash>.json` for refresh state). Renaming a portal in YAML does not invalidate cached authentication as long as its start URL and region stay the same. Legacy cache files are still reused when present and their identity matches.
* **Portal-scoped locking:** Authorization locks live in the temp directory as `go-aws-sso-<hash>.lock`, so concurrent flows for different portals stay independent while concurrent flows for the same portal are serialized.
* **Isolated `--force` and 401 renewal:** Forcing reauthentication or retrying after a 401 removes only the resolved portal's token cache and leaves other portals untouched.
* **Pinned `credential_process` identity:** Generated `credential_process` entries pin the originating `--portal`, `--start-url`, `--region`, and `--config-path` (when set), so switching active portals never breaks credential renewal for existing AWS profiles.

### Configuration

Existing single-portal YAML configs continue to work unchanged without needing `portals:` or `default-portal`:

```yaml
start-url: "https://your-company.awsapps.com/start"
region: "eu-central-1"
```

You can also continue using the optional global `--config-path` flag before any subcommand to choose both the directory and YAML filename:

**Note:** `--config-path` is optional, but when used it must appear before any subcommand (`portal`, `assume`, `refresh`, or `config`), not among the subcommand's options.

```bash
go-aws-sso --config-path "$HOME/sso/portal-a.yaml"
go-aws-sso --config-path "$HOME/sso/portal-a.yaml" config generate --start-url YOUR_START_URL --region YOUR_REGION
go-aws-sso --config-path "$HOME/sso/portal-b.yaml" assume --account-id YOUR_ID --role-name YOUR_ROLE_NAME --profile YOUR_PROFILE_NAME
```

Cache files stay in `~/.aws/sso/cache/`. When a portal-scoped SHA-256 cache file does not exist yet, legacy files are checked for backward compatibility:

- Without `--config-path`: legacy `access-token.json` (when its start URL and region match) and `last-usage.json` are reused.
- With `--config-path`: legacy hostname-suffixed files such as `access-token-company.awsapps.com.json` (when its start URL and region match) and `last-usage-company.awsapps.com.json` are reused.

Explicit CLI flags override YAML values. The selected path is also used by `config generate`, `config edit`, and `portal` subcommands (along with its sibling `.active-portal` file). If it does not exist, the file and parent directories are created using supplied settings, prompting for missing values. Without `--config-path`, the existing default remains: `go-aws-sso/config.yml` inside the OS user config directory.

* If you want to point to a specific non-default Browser, do so via the `BROWSER` environment variable

#### Headless Mode

If you prefer not to have the browser opened automatically during SSO authorization, you can enable **headless mode**:

* via the `--headless` CLI flag
* via the `GO_AWS_SSO_HEADLESS` environment variable (any non-empty value)

When enabled, the verification URL is printed to the terminal and must be opened manually.

```bash
# Flag
$ go-aws-sso --headless

# Environment variable
$ GO_AWS_SSO_HEADLESS=1 go-aws-sso
```

<details><summary>Basics</summary>

```
$ go-aws-sso config
NAME:
   go-aws-sso config - Handles configuration. Note: Config location defaults to $HOME/$CONFIG_DIR/go-aws-sso/config.yml

USAGE:
   go-aws-sso config command [command options] [arguments...]

COMMANDS:
   generate  Generate a config file
   edit      Edit the config file
   help, h   Shows a list of commands or help for one command

OPTIONS:
   --help, -h  show help (default: false)
```

</details>

* <details><summary>Config Generation</summary>

  ```
  $ go-aws-sso config generate --help
  NAME:
     go-aws-sso config generate - Generate a config file

  USAGE:
     go-aws-sso config generate [command options] [arguments...]

  DESCRIPTION:
     Generates a config file. All available properties are interactively prompted if not set with command options.
     Overrides the existing config file!

  OPTIONS:
     --start-url value, -u value   set / override the SSO login start-url. (Example: https://my-login.awsapps.com/start#/)
     --region value, -r value      set / override the AWS region
     --help, -h                    show help
  ```

</details>

* <details><summary>Config Editing</summary>

  ```
  $ go-aws-sso config edit --help
  NAME:
     go-aws-sso config edit - Edit the config file

  USAGE:
     go-aws-sso config edit [command options] [arguments...]

  DESCRIPTION:
     Edit the config file. All available properties are interactively prompted.
     Overrides the existing config file!

  OPTIONS:
     --help, -h  show help (default: false)
  ```

</details>

### Example Usage

```
$ go-aws-sso help
NAME:
   go-aws-sso - Retrieve short-living credentials via AWS SSO & SSOOIDC

USAGE:
   go-aws-sso [global options] command [command options] [arguments...]

VERSION:
   v1.2.0

COMMANDS:
   config   Handles configuration. Note: Config location defaults to $HOME/$CONFIG_DIR/go-aws-sso/config.yml
   portal   Manage configured SSO portals
   refresh  Refresh your previously used credentials.
   assume   Assume directly into an account and SSO role
   console  Open the AWS Management Console in your web browser
   help, h  Shows a list of commands or help for one command

GLOBAL OPTIONS:
   --config-path value          path to the YAML config file (defaults to the OS user config directory/go-aws-sso/config.yml)
   --portal value               select or override the configured SSO portal for this invocation
   --start-url value, -u value  set / override the SSO login start-url. (Example: https://my-login.awsapps.com/start#/)
   --region value, -r value     set / override the AWS region
   --profile value, -p value    the profile name you want to set in your ~/.aws/credentials file (default: "default")
   --persist                    whether or not you want to write your short-living credentials to ~/.aws/credentials (default: false)
   --force                      removes the temporary access token and forces the retrieval of a new token (default: false)
   --debug                      enables debug logging (default: false)
   --headless                   show the verification URL without opening it in a browser (default: false)
   --help, -h                   show help
   --version, -v                print the version
```

---

```
./go-aws-sso

2021/11/08 19:34:40 WARN No Start URL given. Please set it now.
✔ SSO Start URL: https://my-sso-login.awsapps.com
Search: █
? Select your AWS Region. Hint: FuzzySearch supported:
  ▸ us-east-2
    us-east-1
    us-west-1
    us-west-2
    af-south-1
    ap-east-1
    ap-south-1
    ap-northeast-3
    ap-northeast-2
    [...]
2021/11/08 19:34:40 INFO Config file generated: /home/theurichde/.config/go-aws-sso/config.yml
2021/11/08 19:34:40 WARN Please verify your client request: https://device.sso.eu-central-1.amazonaws.com/?user_code=USR-CDE
2021/11/08 19:34:40 INFO Still waiting for authorization...
Search:
? Select your account - Hint: fuzzy search supported. To choose one account directly just enter #{Int}:
  ▸ #0 Awesome API - SDLC YYYYYXXXXXXX
    #1 Team Sandbox XXXXXXXXXXXX
    #2 Awesome API - Production YYYYYYYYYYYY

2021/11/08 19:34:43 INFO Selected account: Team Sandbox - XXXXXXXXXXXX

2021/11/08 19:34:43 INFO Only one role available. Selected role: AWSAdministratorAccess
2021/11/08 19:34:43 INFO Credentials expire at: 2021-11-08 20:34:43 +0100 CET
```

---

## Testing

`TestProcessCredentialProcessTemplateBotocoreOnWindows` checks Windows command quoting against botocore's `_windows_shell_split`. It skips on other operating systems or if Python or botocore is unavailable. To run it locally on Windows, activate a Python environment and use:

```bash
python -m pip install botocore==1.44.3
go test ./pkg/sso -run '^TestProcessCredentialProcessTemplateBotocoreOnWindows$' -v
```

CI runs the full suite on Ubuntu and installs Python 3.14 and botocore on Windows to run this integration test. To skip explicitly, use `go test ./... -skip '^TestProcessCredentialProcessTemplateBotocoreOnWindows$'`.

## Contributions

*Contributions are highly welcome!*

* Feel free to contribute enhancements or bug fixes.
    * Fork this repo, apply your changes and create a PR pointing to this repo and the main branch
* If you have any ideas or suggestions please open an issue and describe your idea or feature request

## License

This project is licensed under the MIT License - see the LICENSE.md file for details
