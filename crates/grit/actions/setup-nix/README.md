# Setup Nix

Locate or install Nix and make its CLI available to later steps using standard paths and symlinks. Most Nix-based runner images already include Nix; this action is for images that do not.

## Inputs

| Input | Type | Default | Description |
|---|---|---|---|
| `install` | boolean | `true` | Install Nix when it is not already present. |
| `installer` | string | `official` | Installer to use when installing: `official` or `determinate`. |
| `extra-conf` | string | empty | Optional lines appended to the user's Nix configuration file. |

## Outputs

| Output | Description |
|---|---|
| `nix-path` | Directory containing the selected `nix` executable. |
| `version` | Version reported by `nix --version`. |

## Behavior

The action checks `$HOME/.nix-profile/bin/nix`, `/nix/var/nix/profiles/default/bin/nix`, and `PATH`. If Nix is missing and `install` is true it runs the selected installer. It then symlinks the Nix tools into `/usr/local/bin` when that directory is writable, so subsequent non-login shell steps find `nix`, `nix-store`, `nix-shell`, `nix-build`, `nix-env`, `nix-instantiate`, `nix-hash` and `nix-channel`. If `extra-conf` is set, the lines are appended to `${XDG_CONFIG_HOME:-$HOME/.config}/nix/nix.conf`.

Because `GITHUB_PATH` and `GITHUB_ENV` are not supported, the action fails if Nix is installed somewhere not on `PATH` and `/usr/local/bin` cannot be written.

## Example

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: actions/setup-nix@v1
    with:
      installer: official
      extra-conf: |
        experimental-features = nix-command flakes
  - run: nix flake check
```
