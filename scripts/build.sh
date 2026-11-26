#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
sdk=$(realpath "${1:?Usage: scripts/build.sh /path/to/OpenWrt-23.05.5-filogic-SDK}")
export STAGING_DIR="$sdk/staging_dir/target-aarch64_cortex-a53_musl"
cross="$sdk/staging_dir/toolchain-aarch64_cortex-a53_gcc-12.3.0_musl/bin/aarch64-openwrt-linux"
scripts/headers.sh
mkdir -p build dist
stage=$(mktemp -d "$PWD/build/ipk.XXXXXX")
trap 'rm -rf "$stage"' EXIT
cp -R files/. "$stage/"

# LuCI uses its own version to cache JavaScript. Give each package release distinct asset URLs.
version=$(sed -n 's/^Version: //p' "$stage/CONTROL/control")
case "$version" in
    ''|*[!a-zA-Z0-9.+-]*) echo "Invalid package version: $version" >&2; exit 1 ;;
esac
asset="dnscrypt-proxy2-$(printf '%s' "$version" | tr '.+' '--')"
web="$stage/www/luci-static/resources"
mv "$web/dnscrypt" "$web/$asset"
mv "$web/view/dnscrypt-proxy2.js" "$web/view/$asset.js"
sed -i -e "s/require dnscrypt\.stamps /require $asset.stamps /" \
    -e "s@dnscrypt/view.css@$asset/view.css@" "$web/view/$asset.js"
sed -i "s/\"path\": \"dnscrypt-proxy2\"/\"path\": \"$asset\"/" \
    "$stage/usr/share/luci/menu.d/luci-app-dnscrypt-proxy2.json"

install -d "$stage/usr/libexec/rpcd" "$stage/usr/share/licenses/luci-app-dnscrypt-proxy2"
"$cross-g++" -std=c++17 -Os -pipe -ffunction-sections -fdata-sections -mcpu=cortex-a53 \
    -Ibuild/include src/config.cpp src/rpc.cpp -static-libstdc++ -shared-libgcc -Wl,--gc-sections \
    -o "$stage/usr/libexec/rpcd/luci.dnscrypt-proxy2"
"$cross-strip" "$stage/usr/libexec/rpcd/luci.dnscrypt-proxy2"
cp dev/third-party-licenses.txt "$stage/usr/share/licenses/luci-app-dnscrypt-proxy2/"
export SOURCE_DATE_EPOCH=1727136000
export TAR_OPTIONS="--owner=0 --group=0"
"$sdk/scripts/ipkg-build" "$stage" "$PWD/dist"
