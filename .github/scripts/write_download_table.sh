#!/usr/bin/env bash
# Writes the text of a GitHub release: a table with a download link for every bytebinder zip in a folder.
#   write_download_table.sh VERSION FOLDER [ADDRESS]
# Fails when a link does not work for a visitor, or when a zip has no place in the table.
set -euo pipefail

version="$1"
package_directory="$2"
address="${3:-https://get.rymote.io/bytebinder}/${version}"
attempts="${DOWNLOAD_CHECK_ATTEMPTS:-12}"

systems=("linux-x64|Linux, x64" "linux-arm64|Linux, ARM64" "macos-arm64|macOS, Apple silicon" "macos-x64|macOS, Intel" "windows|Windows, x64")
builds=(release-static release-shared debug-static debug-shared)

fail() {
    echo "::error::$1" >&2
    exit 1
}

# The download server reads its list of versions about once a minute.
wait_for_download() {
    local attempt
    for ((attempt = 1; attempt <= attempts; attempt++)); do
        if curl -fsI --max-time 20 -o /dev/null "$1" 2> /dev/null; then
            return 0
        fi
        ((attempt == attempts)) || sleep 10
    done
    fail "$1 cannot be downloaded without a license key."
}

wait_for_download "${address}/SHA256SUMS"

rows=""
linked=0
for system in "${systems[@]}"; do
    row="| ${system#*|} |"
    for build in "${builds[@]}"; do
        name="bytebinder-${system%%|*}-v${version}-${build}.zip"
        [[ -f "${package_directory}/${name}" ]] || fail "${name} is missing."
        wait_for_download "${address}/${name}"
        size="$(numfmt --to=iec --suffix=B --format='%.1f' "$(stat -c %s "${package_directory}/${name}")")"
        row+=" [Download](${address}/${name}) (${size}) |"
        linked=$((linked + 1))
    done
    rows+="${row}"$'\n'
done

packages=("${package_directory}"/*.zip)
((${#packages[@]} == linked)) || fail "The folder holds ${#packages[@]} zips, but the table links ${linked}."

cat << TEXT
## Downloads

| System | Release, static | Release, shared | Debug, static | Debug, shared |
|---|---|---|---|---|
${rows}
Each zip contains the headers, the libraries, and the files \`find_package(bytebinder)\` needs. The checksums are in [SHA256SUMS](${address}/SHA256SUMS).

[API reference](https://support.rymote.io/docs/bytebinder/api) and [guides](https://support.rymote.io/docs/bytebinder)
TEXT
