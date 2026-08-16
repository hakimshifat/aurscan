# Installing aurscan

## Fastest safe setup

The supported user-space installer creates an isolated virtual environment and a launcher without requiring root. Download it separately so you can inspect it before execution:

```bash
curl --fail --location https://raw.githubusercontent.com/hakimshifat/aurscan/main/install.sh --output /tmp/aurscan-install.sh
less /tmp/aurscan-install.sh
bash /tmp/aurscan-install.sh
```

Then make the launcher discoverable and verify the installation:

```bash
export PATH="$HOME/.local/bin:$PATH"
aurscan doctor
aurscan version
```

For a persistent PATH configuration, add the export line to the startup file used by your shell, such as `~/.bashrc` or `~/.zshrc`.

## What the installer changes

| Location | Purpose |
|---|---|
| `~/.local/share/aurscan/venv` | Isolated Python environment containing aurscan and its dependencies. |
| `~/.local/bin/aurscan` | User-level launcher symlink. |

The installer is designed to be rerun for upgrades. It does not install packages with pacman, write to system Python, build AUR packages, or modify the host beyond the selected user-owned directories.

## Configuration

Use `AURSCAN_HOME` to select the virtual-environment directory, `AURSCAN_BIN_DIR` to select the launcher directory, and `AURSCAN_PYTHON` to select a specific Python 3.12+ interpreter:

```bash
AURSCAN_HOME="$HOME/.local/share/aurscan" \
AURSCAN_BIN_DIR="$HOME/.local/bin" \
AURSCAN_PYTHON="$(command -v python3.12)" \
bash /tmp/aurscan-install.sh
```

The remote archive URL can be overridden for testing or a controlled mirror with `AURSCAN_SOURCE_URL`. The default is the repository's `main` branch archive.

## Repository checkout

For contributors or users who want the source tree:

```bash
git clone https://github.com/hakimshifat/aurscan.git
cd aurscan
./install.sh
```

The same script detects the local `pyproject.toml` and installs from the checkout instead of downloading an archive.

## pipx alternative

If pipx is already installed, it provides another isolated installation path:

```bash
pipx install 'aurscan @ git+https://github.com/hakimshifat/aurscan.git'
aurscan doctor
```

## Troubleshooting

If the installer reports that Python is too old, install Python 3.12 or newer and rerun with `AURSCAN_PYTHON=/full/path/to/python3.12`. If `aurscan: command not found` appears after a successful install, run `export PATH="$HOME/.local/bin:$PATH"` and add that line to your shell profile. If a non-symlink file already exists at the launcher path, move it aside or choose another `AURSCAN_BIN_DIR`.

The installed command is intentionally refused when a normal scan is run as root. Use a regular user account for static scanning.

## Uninstall

Remove the installer-managed environment and launcher with:

```bash
rm -rf "$HOME/.local/share/aurscan"
rm -f "$HOME/.local/bin/aurscan"
```
