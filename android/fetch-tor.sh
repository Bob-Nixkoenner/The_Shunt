#!/usr/bin/env bash
# Fetches the Tor program for the Android app (built-in Tor, see
# docs and android-tor-plan.md): libtor.so from the Guardian Project's
# tor-android AAR on Maven Central, checked against a pinned SHA-256, for
# arm64 and x86_64 -> android/app/src/main/jniLibs/<abi>/libtor.so.
# (Like libopenvpn.so it is a program, not a library; the name is what Android
# lets an app run from its library folder.) Tor is BSD-3-Clause.
# Update: change VER and SHA (sha256sum of the .aar), also packaging/tor-versions.json.
set -euo pipefail
cd "$(dirname "$0")/.."

VER=0.4.9.17
SHA=9ffd3a8dab490733e1b29c7966922a9078989cd4ee386201a57d6c39d1403ddc
URL=https://repo1.maven.org/maven2/info/guardianproject/tor-android/$VER/tor-android-$VER.aar
CACHE=${CACHE:-$HOME/.cache/shunt-tor}
OUT=android/app/src/main/jniLibs
mkdir -p "$CACHE"
AAR=$CACHE/tor-android-$VER.aar
if ! { [ -f "$AAR" ] && echo "$SHA  $AAR" | sha256sum -c --status; }; then
	curl -fsSL -o "$AAR" "$URL"
	echo "$SHA  $AAR" | sha256sum -c --status || { echo "tor-android $VER: checksum mismatch" >&2; rm -f "$AAR"; exit 1; }
fi
for abi in arm64-v8a x86_64; do
	mkdir -p "$OUT/$abi"
	unzip -p "$AAR" "jni/$abi/libtor.so" > "$OUT/$abi/libtor.so"
	chmod 755 "$OUT/$abi/libtor.so"
done
echo "libtor.so $VER -> $OUT/{arm64-v8a,x86_64}"

# GeoIP tables (exit country on the tunnel card; tor-android has none): from the
# Tor Expert Bundle the Windows build ships, same pin (packaging/tor-versions.json,
# verified by .github/scripts/tor-bundle.sh). Packed as assets, the app copies
# them next to the Tor folders (files/tor/geoip*), the engine points tor at them.
BVER=$(sed -n 's/.*"tor-bundle-windows": *"\([^"]*\)".*/\1/p' packaging/tor-versions.json)
BSHA=$(sed -n 's/.*"tor-bundle-windows-sha256": *"\([^"]*\)".*/\1/p' packaging/tor-versions.json)
TGZ=$CACHE/tor-expert-bundle-windows-x86_64-$BVER.tar.gz
if ! { [ -f "$TGZ" ] && echo "$BSHA  $TGZ" | sha256sum -c --status; }; then
	# dist.torproject.org keeps only the newest release; older pins are in the archive
	curl -fsSL -o "$TGZ" "https://dist.torproject.org/torbrowser/$BVER/tor-expert-bundle-windows-x86_64-$BVER.tar.gz" \
		|| curl -fsSL -o "$TGZ" "https://archive.torproject.org/tor-package-archive/torbrowser/$BVER/tor-expert-bundle-windows-x86_64-$BVER.tar.gz"
	echo "$BSHA  $TGZ" | sha256sum -c --status || { echo "tor expert bundle $BVER: checksum mismatch" >&2; rm -f "$TGZ"; exit 1; }
fi
GEO=android/app/src/main/tor-assets/tor
mkdir -p "$GEO"
tar xzf "$TGZ" -C "$GEO" --strip-components=1 data/geoip data/geoip6
echo "geoip, geoip6 (bundle $BVER) -> $GEO"

