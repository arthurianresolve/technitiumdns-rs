# Source for the Linux .NET QUIC reference captures. The caller supplies the repository root.
if [[ $(uname -m) != x86_64 ]] || ! grep -q '^VERSION_ID="13"$' /etc/os-release; then
    printf 'The pinned MsQuic package requires Debian 13 x86_64\n' >&2
    exit 2
fi
deps="$root/.reference/transport-deps/msquic-2.6.3"
mkdir -p "$deps"
package="$deps/libmsquic.deb"
if [[ ! -f $package ]]; then
    curl -fsSL --retry 2 -o "$deps/libmsquic.download" \
        https://packages.microsoft.com/debian/13/prod/pool/main/libm/libmsquic/libmsquic_2.6.3_amd64.deb
    mv "$deps/libmsquic.download" "$package"
fi
printf '%s  %s\n' ec8fbb2509a751d2608f2262e3be78b52139767b35c3cf6a6ce0d08d55de6f60 "$package" | sha256sum --check
dpkg-deb -x "$package" "$deps/root"
export LD_LIBRARY_PATH="$deps/root/usr/lib/x86_64-linux-gnu"
