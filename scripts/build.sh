#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
sdk=$(realpath "${1:?Usage: scripts/build.sh /path/to/OpenWrt-filogic-SDK}")
export STAGING_DIR="$sdk/staging_dir/target-aarch64_cortex-a53_musl"
set -- "$sdk"/staging_dir/toolchain-aarch64_cortex-a53_gcc-*_musl
if [ "$#" -ne 1 ] || [ ! -d "$1" ]; then
    echo "Expected one aarch64_cortex-a53 toolchain in the SDK." >&2
    exit 1
fi
cross="$1/bin/aarch64-openwrt-linux"
scripts/headers.sh
mkdir -p build dist
work=$(mktemp -d "$PWD/build/package.XXXXXX")
trap 'rm -rf "$work"' EXIT
stage="$work/files"
mkdir -m 700 "$stage"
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
host="$sdk/staging_dir/host/bin"
if [ -x "$host/apk" ]; then
    chmod 755 "$stage"
    mv "$stage/CONTROL" "$work/CONTROL"
    control="$work/CONTROL"
    name=$(sed -n 's/^Package: //p' "$control/control")
    arch=$(sed -n 's/^Architecture: //p' "$control/control")
    depends=$(sed -n 's/^Depends: //p' "$control/control" | tr -d ',')
    description=$(sed -n 's/^Description: //p' "$control/control")
    apk_version=$(printf '%s' "$version" | sed 's/-\([0-9][0-9]*\)$/-r\1/')
    output="${name}-${apk_version}_${arch}.apk"
    # apk records names from its root's passwd and group files.
    mkdir -p "$work/apk-root/etc"
    printf 'root:x:%s:%s::/:/bin/sh\n' "$(id -u)" "$(id -g)" > "$work/apk-root/etc/passwd"
    printf 'root:x:%s:\n' "$(id -g)" > "$work/apk-root/etc/group"
    find "$stage" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
    "$host/apk" --root "$work/apk-root" mkpkg --xattrs=no --files "$stage" --output "$work/$output" \
        --info "name:$name" --info "version:$apk_version" --info "arch:$arch" \
        --info "depends:$depends" --info "description:$description" \
        --script "post-install:$control/postinst" --script "post-upgrade:$control/postinst" \
        --script "post-deinstall:$control/postrm"
    mv "$work/$output" "$PWD/dist/"
    printf 'Packaged %s\n' "$PWD/dist/$output"
else
    export TAR_OPTIONS="--owner=0 --group=0"
    "$sdk/scripts/ipkg-build" "$stage" "$PWD/dist"
fi
