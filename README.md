# LuCI DNSCrypt Proxy

Manage and test DNSCrypt and DoH resolvers in **Services → DNSCrypt Proxy 2**. The app accepts DNS stamps, generates DoH stamps from URLs, and configures load balancing, bootstrap DNS, and HTTP/3. It checks DNS after applying changes and rolls back if the check fails.

Tested on OpenWrt 23.05.5 (`mediatek/filogic`, `aarch64_cortex-a53`) with `dnscrypt-proxy2 2.1.5-1`. The app expects an existing setup where dnsmasq forwards to dnscrypt-proxy at `127.0.0.53:53`.

## Build

On x86-64 Linux, install Node.js, a C++17 compiler, curl, and standard GNU build tools. Run the following from the repository root.

```sh
sdk=openwrt-sdk-23.05.5-mediatek-filogic_gcc-12.3.0_musl.Linux-x86_64
curl -fsSL "https://downloads.openwrt.org/releases/23.05.5/targets/mediatek/filogic/$sdk.tar.xz" -o "/tmp/$sdk.tar.xz"
echo "dd55d11661a149bccd75383ba9e5632e3ab23b44912a7cf5c3b59d42c9352f8c  /tmp/$sdk.tar.xz" | sha256sum -c -
tar -xf "/tmp/$sdk.tar.xz" -C /tmp
scripts/test.sh
scripts/build.sh "/tmp/$sdk"
```

The IPK is written to `dist/`.

## Install or upgrade

Run these commands from the directory containing the IPK. Replace `root@OpenWrt` with your router's SSH address.

```sh
scp -O luci-app-dnscrypt-proxy2_1.2.2-2_aarch64_cortex-a53.ipk root@OpenWrt:/tmp/
ssh root@OpenWrt
```

On the router, back up your existing configuration and install the IPK.

```sh
cd /etc/dnscrypt-proxy2 &&
    (test -e dnscrypt-proxy.toml.before-luci || cp -p dnscrypt-proxy.toml dnscrypt-proxy.toml.before-luci) &&
    opkg install /tmp/luci-app-dnscrypt-proxy2_1.2.2-2_aarch64_cortex-a53.ipk
```

Open or refresh **Services → DNSCrypt Proxy 2**. After applying changes, run `nslookup example.com 127.0.0.53` on the router and check that DNS also works from a wired client.
