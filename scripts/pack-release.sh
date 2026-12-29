#!/bin/sh
# Pack the client and server binaries for one release target.
set -eu

version=$1
target=$2
name="echom-${version}-${target}"
root="dist/${name}"
bin_dir="target/${target}/release"

mkdir -p "$root"
cp "${bin_dir}/echom" "${bin_dir}/echom-server" "$root/"
cp LICENSE README.md "$root/"

if [ "$(uname -s)" = Darwin ]; then
  codesign -s - -f "${root}/echom" "${root}/echom-server"
fi

tar -C dist -czf "dist/${name}.tar.gz" "$name"
