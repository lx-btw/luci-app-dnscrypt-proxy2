# LuCI DNSCrypt Proxy

Manage and test DNSCrypt and DoH resolvers in **Services → DNSCrypt Proxy 2**. The app accepts DNS stamps, generates DoH stamps from URLs, and configures DNS listeners, load balancing, bootstrap DNS, and HTTP/3. It checks DNS after applying changes and rolls back if the check fails. You can also start, restart, stop, and toggle autostart for the service.

The packages target `mediatek/filogic` (`aarch64_cortex-a53`). Use the IPK for OpenWrt 23.05 and the APK for OpenWrt 25.12. The app uses the DNSCrypt Proxy listeners configured in `listen_addresses`.

## Build

On x86-64 Linux, install Node.js, a C++17 compiler, curl, and standard GNU build tools. Run `scripts/test.sh` and use the SDK for your OpenWrt version from the repository root.

### OpenWrt 23.05.5

```sh
sdk=openwrt-sdk-23.05.5-mediatek-filogic_gcc-12.3.0_musl.Linux-x86_64
curl -fsSL "https://downloads.openwrt.org/releases/23.05.5/targets/mediatek/filogic/$sdk.tar.xz" -o "/tmp/$sdk.tar.xz"
echo "dd55d11661a149bccd75383ba9e5632e3ab23b44912a7cf5c3b59d42c9352f8c  /tmp/$sdk.tar.xz" | sha256sum -c -
tar -xf "/tmp/$sdk.tar.xz" -C /tmp
scripts/build.sh "/tmp/$sdk"
```

### OpenWrt 25.12.6

```sh
sdk=openwrt-sdk-25.12.6-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64
curl -fsSL "https://downloads.openwrt.org/releases/25.12.6/targets/mediatek/filogic/$sdk.tar.zst" -o "/tmp/$sdk.tar.zst"
echo "1c04ac47bdfc361d6aab299eb520d570e368013dedcb8d29cf39dc7168ae642e  /tmp/$sdk.tar.zst" | sha256sum -c -
tar -xf "/tmp/$sdk.tar.zst" -C /tmp
scripts/build.sh "/tmp/$sdk"
```

The package is written to `dist/`. Extracting the 25.12 SDK also requires `zstd`.

## Install or upgrade

Run these commands from the directory containing the package. Replace `root@OpenWrt` with your router's SSH address and use the filename for your OpenWrt version.

```sh
package=luci-app-dnscrypt-proxy2_1.3.0-1_aarch64_cortex-a53.ipk
# For OpenWrt 25.12, use luci-app-dnscrypt-proxy2-1.3.0-r1_aarch64_cortex-a53.apk.
scp -O "$package" root@OpenWrt:/tmp/
ssh root@OpenWrt
```

On the router, back up your existing configuration before installing.

```sh
cd /etc/dnscrypt-proxy2 &&
    (test -e dnscrypt-proxy.toml.before-luci || cp -p dnscrypt-proxy.toml dnscrypt-proxy.toml.before-luci)
```

On OpenWrt 23.05, install the IPK.

```sh
opkg install /tmp/luci-app-dnscrypt-proxy2_1.3.0-1_aarch64_cortex-a53.ipk
```

On OpenWrt 25.12, install the APK.

```sh
apk add --allow-untrusted /tmp/luci-app-dnscrypt-proxy2-1.3.0-r1_aarch64_cortex-a53.apk
```

Open or refresh **Services → DNSCrypt Proxy 2**. After applying changes, check all addresses under **Diagnostics** and verify DNS from a wired client.

To move a listener used by dnsmasq, add the new address under **DNS listen addresses** and apply. In **Network → DHCP and DNS**, change the forwarder to the new address, for example `127.0.0.1#5353`. Verify client DNS, then remove the old listener.
