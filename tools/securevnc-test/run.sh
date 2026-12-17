#!/bin/bash
# Pomoc Rolas - SecureVNC regression test (runs on Linux, used by GitHub Actions).
#
# Builds the app's SecureVNC module (app/src/main/cpp/rolas_securevnc.c) with
# LibVNCServer + mbedTLS from the submodules into a small test server, then
# connects with the SecureVNCPlugin client implementation of bVNC (an Android
# UltraVNC-compatible viewer), both directly and through the Rolas UltraVNC
# repeater (Mode II). Verifies: handshake, wrong passphrase rejection, and a
# full encrypted framebuffer transfer.
#
# Requirements: gcc, cmake, make, g++, zlib, javac/java 17+, BouncyCastle
# (Debian/Ubuntu: apt-get install libbcprov-java), git.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HERE="$ROOT/tools/securevnc-test"
WORK="${WORK:-$(mktemp -d)}"
BVNC_COMMIT=66b81d98a40e701dd4ba00f0a279545396d27c0a
REPEATER_COMMIT=2d14669e8a63dad1315da89c1db1ef9f2acb3a4b
BCPROV="${BCPROV:-$(ls /usr/share/java/bc*.jar 2>/dev/null | grep -v -- "-[0-9]" | tr '\n' ':' | sed 's/:$//')}"
echo "BouncyCastle classpath: $BCPROV"
PASS='Test#1234'
export JAVA_TOOL_OPTIONS=

echo "== build libvncserver + mbedTLS"
cmake -S "$ROOT/libvncserver" -B "$WORK/lvb" -DWITH_OPENSSL=OFF -DWITH_GNUTLS=OFF -DWITH_GCRYPT=OFF \
  -DWITH_SYSTEMD=OFF -DWITH_EXAMPLES=OFF -DWITH_TESTS=OFF -DBUILD_SHARED_LIBS=OFF -DWITH_FFMPEG=OFF \
  -DWITH_SDL=OFF -DWITH_GTK=OFF -DWITH_LIBSSHTUNNEL=OFF -DWITH_JPEG=OFF -DWITH_PNG=OFF >/dev/null
cmake --build "$WORK/lvb" --target vncserver -j"$(nproc)" >/dev/null
cmake -S "$ROOT/mbedtls" -B "$WORK/mb" -DENABLE_PROGRAMS=OFF -DENABLE_TESTING=OFF -DGEN_FILES=OFF \
  -DMBEDTLS_FATAL_WARNINGS=OFF >/dev/null
cmake --build "$WORK/mb" --target mbedcrypto -j"$(nproc)" >/dev/null

echo "== build test server"
gcc -O1 -g -Wall -Wextra -Wno-unused-parameter -Werror=implicit-function-declaration \
  -I"$ROOT/libvncserver/include" -I"$WORK/lvb/include" -I"$ROOT/mbedtls/include" -I"$ROOT/app/src/main/cpp" \
  -o "$WORK/testserver" "$HERE/testserver.c" "$ROOT/app/src/main/cpp/rolas_securevnc.c" \
  "$WORK/lvb/libvncserver.a" "$WORK/mb/library/libmbedcrypto.a" -lz -lpthread

echo "== fetch bVNC SecureVNCPlugin client ($BVNC_COMMIT)"
if [ ! -d "$WORK/bvnc" ]; then
  git init -q "$WORK/bvnc"
  git -C "$WORK/bvnc" remote add origin https://github.com/iiordanov/remote-desktop-clients
  git -C "$WORK/bvnc" fetch -q --depth 1 --filter=blob:none origin "$BVNC_COMMIT"
  git -C "$WORK/bvnc" sparse-checkout set bVNC/src/main/java/com/iiordanov/bVNC bVNC/src/main/java/com/tigervnc
  git -C "$WORK/bvnc" checkout -q FETCH_HEAD
fi
B="$WORK/bvnc/bVNC/src/main/java"
mkdir -p "$WORK/jsrc/com/iiordanov/bVNC/exceptions" "$WORK/jsrc/com/tigervnc/rdr" "$WORK/jsrc/com/tigervnc/rfb"
cp "$B"/com/iiordanov/bVNC/SecureVNCPlugin*.java "$B/com/iiordanov/bVNC/SecureVncConfig.java" \
   "$B/com/iiordanov/bVNC/RfbAuthChannel.java" "$WORK/jsrc/com/iiordanov/bVNC/"
cp "$B/com/iiordanov/bVNC/exceptions/SecureVNCPluginException.java" "$WORK/jsrc/com/iiordanov/bVNC/exceptions/"
cp "$B/com/tigervnc/rdr/InStream.java" "$B/com/tigervnc/rdr/OutStream.java" "$WORK/jsrc/com/tigervnc/rdr/"
cp "$B/com/tigervnc/rfb/AuthFailureException.java" "$WORK/jsrc/com/tigervnc/rfb/"
mkdir -p "$WORK/jout"
javac -nowarn -d "$WORK/jout" -cp "$BCPROV" $(find "$WORK/jsrc" "$HERE/java" -name '*.java')
J="java -cp $WORK/jout:$BCPROV test.SvncTestClient"

cleanup() { kill $(jobs -p) 2>/dev/null || true; }
trap cleanup EXIT
fail=0

echo "== test 1: direct connection, correct passphrase"
"$WORK/testserver" "$PASS" 15959 >"$WORK/srv1.log" 2>&1 &
sleep 2
$J 127.0.0.1 15959 "$PASS" || { echo "FAIL: direct session"; fail=1; }

echo "== test 2: wrong passphrase must be rejected"
set +e; $J 127.0.0.1 15959 "wrong-$PASS"; rc=$?; set -e
[ $rc -eq 2 ] || { echo "FAIL: wrong passphrase not rejected (rc=$rc)"; fail=1; }

echo "== test 3: through the Rolas UltraVNC repeater (Mode II, ID)"
if [ ! -d "$WORK/rep" ]; then
  git init -q "$WORK/rep"
  git -C "$WORK/rep" remote add origin https://github.com/rolaselectronics/uvncrepeater-native-dsm
  git -C "$WORK/rep" fetch -q --depth 1 origin "$REPEATER_COMMIT"
  git -C "$WORK/rep" checkout -q FETCH_HEAD
fi
make -s -C "$WORK/rep/daemon" CFLAGS='-O2 -fno-strict-aliasing -w' >/dev/null
sed -e 's/^runasuser.*/runasuser = '"$(id -un)"'/' -e 's/^useeventinterface.*/useeventinterface = false/' \
    -e 's/^viewerport.*/viewerport = 15901/' -e 's/^serverport.*/serverport = 15500/' \
    "$WORK/rep/daemon/uvncrepeater.ini" > "$WORK/rep.ini"
"$WORK/rep/daemon/repeater" "$WORK/rep.ini" >"$WORK/rep.log" 2>&1 &
sleep 1
"$WORK/testserver" "$PASS" rep 127.0.0.1 15500 483920 >"$WORK/srv2.log" 2>&1 &
sleep 2
$J 127.0.0.1 15901 "$PASS" ID:483920 || { echo "FAIL: repeater session"; fail=1; }

if [ $fail -ne 0 ]; then
  echo "--- server logs"; cat "$WORK"/srv*.log; echo "--- repeater log"; cat "$WORK/rep.log" || true
  exit 1
fi
echo "ALL SECUREVNC TESTS PASSED"
