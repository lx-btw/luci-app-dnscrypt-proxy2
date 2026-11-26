#!/bin/sh
set -eu
fetch() {
    dest=$1
    url=$2
    digest=$3
    if [ -f "$dest" ] && echo "$digest  $dest" | sha256sum -c --status; then return; fi
    mkdir -p "$(dirname "$dest")"
    curl -fsSL --retry 2 "$url" -o "$dest.tmp"
    echo "$digest  $dest.tmp" | sha256sum -c -
    mv "$dest.tmp" "$dest"
}
fetch build/include/toml++/toml.hpp https://raw.githubusercontent.com/marzer/tomlplusplus/v3.4.0/toml.hpp 6b5172ad4dd6519aec67b919181fa7a38a2234131e5b2afa232dfe444819783e
fetch build/include/nlohmann/json.hpp https://raw.githubusercontent.com/nlohmann/json/v3.11.3/single_include/nlohmann/json.hpp 9bea4c8066ef4a1c206b2be5a36302f8926f7fdc6087af5d20b417d0cf103ea6
