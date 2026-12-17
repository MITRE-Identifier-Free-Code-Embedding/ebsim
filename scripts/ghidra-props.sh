# Shared helpers for the BSimEmbedding development scripts: locate a Ghidra installation and read
# values from its Ghidra/application.properties. Source this file; it only defines functions.
# shellcheck shell=bash

# Print PATH as an absolute path with every symlink resolved (portable: no realpath/readlink -f).
ghidra_resolve_path() {
	local path="$1" target
	while [[ -L "$path" ]]; do
		target="$(readlink "$path")"
		if [[ "$target" == /* ]]; then
			path="$target"
		else
			path="$(dirname "$path")/$target"
		fi
	done
	printf '%s/%s\n' "$(cd -P "$(dirname "$path")" && pwd)" "$(basename "$path")"
}

# Print the value of KEY from the Java properties file FILE, without CRs or surrounding whitespace.
# Prints nothing when the key is absent.
props_get() {
	local file="$1" key="$2" value
	value="$(awk -v key="$key" 'index($0, key "=") == 1 { print substr($0, length(key) + 2); exit }' \
		"$file" | tr -d '\r')"
	value="${value#"${value%%[![:space:]]*}"}"
	value="${value%"${value##*[![:space:]]}"}"
	printf '%s\n' "$value"
}

# Print DIR/Ghidra/application.properties as an absolute path when DIR is a Ghidra installation;
# fail otherwise.
ghidra_install_props() {
	local dir="$1"
	[[ -n "$dir" && -f "$dir/Ghidra/application.properties" ]] || return 1
	printf '%s/Ghidra/application.properties\n' "$(cd "$dir" && pwd)"
}

# Print application.properties of the Ghidra the build scripts compile against:
# $GHIDRA_INSTALL_DIR when set, else the installation this extension is checked out inside
# (EXT_ROOT is <install>/Ghidra/Extensions/<name>).
ghidra_build_props() {
	local ext_root="$1"
	if [[ -n "${GHIDRA_INSTALL_DIR:-}" ]]; then
		ghidra_install_props "$GHIDRA_INSTALL_DIR" || {
			echo "error: GHIDRA_INSTALL_DIR is not a Ghidra installation" \
				"(no Ghidra/application.properties): $GHIDRA_INSTALL_DIR" >&2
			return 1
		}
	else
		# cd resolves .. lexically, so a symlinked Extensions/<name> still finds its install.
		ghidra_install_props "$(cd "$ext_root/../../.." 2>/dev/null && pwd)" || {
			echo "error: set GHIDRA_INSTALL_DIR to the Ghidra installation to build against" \
				"(this checkout is not inside <ghidra>/Ghidra/Extensions/)" >&2
			return 1
		}
	fi
}

# Print the Java release Ghidra compiles for (application.java.compiler), e.g. 21 or 25.
ghidra_java_release() {
	local props="$1" release
	release="$(props_get "$props" application.java.compiler)"
	[[ "$release" =~ ^[0-9]+$ ]] || {
		echo "error: cannot read application.java.compiler from $props" >&2
		return 1
	}
	printf '%s\n' "$release"
}

# Print the name of Ghidra's per-version user-settings folder, e.g. ghidra_12.2_PUBLIC. Matches
# Ghidra's ApplicationIdentifier: application name lowercased and release name uppercased, with
# all whitespace removed.
ghidra_settings_dir_name() {
	local props="$1" name version release
	name="$(props_get "$props" application.name | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
	version="$(props_get "$props" application.version | tr -d '[:space:]')"
	release="$(props_get "$props" application.release.name | tr '[:lower:]' '[:upper:]' | tr -d '[:space:]')"
	[[ -n "$name" && -n "$version" && -n "$release" ]] || {
		echo "error: cannot read the Ghidra name, version and release from $props" >&2
		return 1
	}
	printf '%s_%s_%s\n' "$name" "$version" "$release"
}
