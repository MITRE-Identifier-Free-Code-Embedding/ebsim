#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/ghidra-props.sh
source "$ROOT/scripts/ghidra-props.sh"

# Install for $GHIDRA_INSTALL_DIR (or the Ghidra tree this checkout sits in); build-extension.sh
# below compiles against the same installation.
APP_PROPS="$(ghidra_build_props "$ROOT")"
settings_dir_name="$(ghidra_settings_dir_name "$APP_PROPS")"

replace=false
if [[ "${1:-}" == "--replace" ]]; then
	replace=true
fi

case "$(uname -s)" in
	Darwin)
		settings_root="$HOME/Library/ghidra/$settings_dir_name"
		;;
	Linux|FreeBSD)
		settings_root="${XDG_CONFIG_HOME:-$HOME/.config}/ghidra/$settings_dir_name"
		;;
	*)
		echo "Unsupported OS for automatic install. Use Ghidra File -> Install Extensions." >&2
		exit 1
		;;
esac

install_root="$settings_root/Extensions"
destination="$install_root/BSimEmbedding"

bash "$ROOT/scripts/build-extension.sh"

mkdir -p "$install_root"

if [[ -e "$destination" ]]; then
	if [[ "$replace" != true ]]; then
		echo "Destination already exists: $destination" >&2
		echo "Run with --replace to replace it after making a backup." >&2
		exit 1
	fi
	backup="${destination}.bak.$(date +%Y%m%d%H%M%S)"
	mv "$destination" "$backup"
	echo "Moved previous install to $backup"
fi

mkdir -p "$destination/lib"
cp "$ROOT/extension.properties" "$destination/"
cp "$ROOT/Module.manifest" "$destination/"
cp "$ROOT/README.md" "$destination/"
cp "$ROOT/lib/BSimEmbedding.jar" "$destination/lib/"

echo "Installed BSimEmbedding to $destination"
echo "Restart Ghidra, then enable the plugin in File -> Configure under the BSim package/category."
