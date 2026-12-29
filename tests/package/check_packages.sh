#!/usr/bin/env bash
# Unpacks every bytebinder zip in a folder, then builds and runs a small program with each one.
#   check_packages.sh FOLDER
set -euo pipefail

source_directory="$(cd "$(dirname "$0")" && pwd)"
package_directory="$(cd "$1" && pwd)"
work_directory="$(mktemp -d)"
trap 'rm -rf "${work_directory}"' EXIT

if command -v cygpath > /dev/null; then
    source_directory="$(cygpath -m "${source_directory}")"
    package_directory="$(cygpath -m "${package_directory}")"
    work_directory="$(cygpath -m "${work_directory}")"
fi

checked=0
for package in "${package_directory}"/bytebinder-*.zip; do
    [[ -f "${package}" ]] || continue
    name="$(basename "${package}" .zip)"
    link_type="${name##*-}"
    build_type="Release"
    [[ "${name}" == *-debug-* ]] && build_type="Debug"

    echo "Checking ${name}"
    (cd "${work_directory}" && cmake -E tar xf "${package}")
    cmake -S "${source_directory}" -B "${work_directory}/build-${name}" \
        "-DCMAKE_PREFIX_PATH=${work_directory}/${name}" \
        "-DCMAKE_BUILD_TYPE=${build_type}" \
        "-DBYTEBINDER_LINK_TYPE=${link_type}"
    cmake --build "${work_directory}/build-${name}" --config "${build_type}"
    ctest --test-dir "${work_directory}/build-${name}" -C "${build_type}" --output-on-failure --timeout 60
    checked=$((checked + 1))
done

if [[ "${checked}" -eq 0 ]]; then
    echo "There are no packages in ${package_directory}." >&2
    exit 1
fi
echo "Checked ${checked} packages."
