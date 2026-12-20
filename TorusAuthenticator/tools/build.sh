#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source release.properties
: "${TORUS_GRADLE_LIB:?Run this project through its Gradle wrapper.}"

java_command="${JAVA_HOME:+$JAVA_HOME/bin/}java"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
platform="$sdk/platforms/android-$COMPILE_SDK/android.jar"
tools="${sdk:+$sdk/build-tools/$BUILD_TOOLS}"
kotlin="$TORUS_GRADLE_LIB/kotlin-compiler-embeddable-2.0.21.jar"
runtime=(
    app/libs/kotlin-stdlib-2.0.21.jar
    app/libs/bcprov-jdk18on-1.87.jar
    app/libs/zxing-core-3.5.3.jar
)
tests=(test-libs/org-json-20250517.jar test-libs/junit-4.13.2.jar test-libs/hamcrest-core-1.3.jar)
join_paths() { local IFS=:; printf '%s' "$*"; }
compiler=("$java_command" -cp "$TORUS_GRADLE_LIB/*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler
    -no-stdlib -no-reflect -jvm-target 17)
src=app/src/main/java/uk/jj/torusauthenticator
mkdir -p app/build
work="$(mktemp -d "$PWD/app/build/.build.XXXXXXXX")"
trap 'rm -rf "$work"' EXIT

if [[ ! -f "$kotlin" ]]; then
    printf 'This project needs the Kotlin compiler bundled with its pinned Gradle distribution.\n' >&2
    exit 1
fi

if [[ "${1:-}" == test ]]; then
    mapfile -t test_sources < <(find app/src/test/java -name '*.kt' | sort)
    if [[ ! -f "$platform" ]]; then
        printf 'Install Android SDK Platform %s to run the backup regression tests.\n' "$COMPILE_SDK" >&2
        exit 1
    fi
    classpath="$(join_paths "${runtime[@]}" "${tests[@]}")"
    "${compiler[@]}" -classpath "$classpath:$platform" -d "$work/tests" \
        "$src/Otp.kt" "$src/Crypto.kt" "$src/Imports.kt" "$src/Storage.kt" "$src/BackupFolderAccess.kt" "${test_sources[@]}"
    "$java_command" -cp "$work/tests:$classpath" org.junit.runner.JUnitCore uk.jj.torusauthenticator.CoreTests uk.jj.torusauthenticator.BackupRegressionTests
    exit
fi

if [[ "${1:-}" != release ]]; then
    printf 'Choose release or test.\n' >&2
    exit 1
fi
aapt="$tools/aapt2"
if [[ ! -f "$platform" || ! -x "$aapt" ]]; then
    printf 'Install Android SDK platform %s and build tools %s, then set ANDROID_HOME.\n' "$COMPILE_SDK" "$BUILD_TOOLS" >&2
    exit 1
fi

signing="${TORUS_SIGNING_DIR:-..}"
passwords="$signing/torusauthenticator-keystore-passwords.txt"
keystore="$signing/torusauthenticator-release.jks"
sign=1
if [[ ! -f "$passwords" || ! -f "$keystore" ]]; then
    printf 'No signing files found: building an unsigned APK. Place the two signing files next to the source project folder or set TORUS_SIGNING_DIR to sign it.\n' >&2
    sign=0
fi

mkdir -p "$work/generated" "$work/ids" "$work/dex" app/build/outputs/apk/release
"$aapt" compile --dir app/src/main/res -o "$work/res.zip"
"$aapt" link -I "$platform" --manifest app/src/main/AndroidManifest.xml --min-sdk-version "$MIN_SDK" \
    --target-sdk-version "$TARGET_SDK" --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" \
    --java "$work/generated" -A app/src/main/assets -o "$work/resources.apk" "$work/res.zip"
package_path="${PACKAGE//.//}"
"$java_command" -m jdk.compiler/com.sun.tools.javac.Main -source 17 -target 17 -Xlint:-options \
    -d "$work/ids" "$work/generated/$package_path/R.java"
mapfile -t kotlin_sources < <(find app/src/main/java -name '*.kt' | sort)
"${compiler[@]}" -classpath "$(join_paths "$platform" "$work/ids" "${runtime[@]}")" \
    -d "$work/classes" "${kotlin_sources[@]}"
"$java_command" -m jdk.jartool/sun.tools.jar.Main cf "$work/torus.jar" -C "$work/classes" . -C "$work/ids" .

# Ignore the desktop multi-release overrides. Android uses the base provider classes.
python3 - "$work" "${runtime[@]}" <<'PY'
import pathlib
import sys
import zipfile

output = pathlib.Path(sys.argv[1])
for item in sys.argv[2:]:
    path = pathlib.Path(item)
    with zipfile.ZipFile(path) as source, zipfile.ZipFile(output / path.name, "w", zipfile.ZIP_DEFLATED) as target:
        for member in source.namelist():
            if not member.endswith(".class") or member.startswith("META-INF/") or member == "module-info.class":
                continue
            target.writestr(member, source.read(member))
PY
dex_runtime=()
for library in "${runtime[@]}"; do dex_runtime+=("$work/${library##*/}"); done
"$tools/d8" --release --min-api "$MIN_SDK" --lib "$platform" --output "$work/dex" "$work/torus.jar" "${dex_runtime[@]}"
python3 tools/apk_zip.py "$work/resources.apk" "$work/dex" "$work/unsigned.apk"

"$tools/zipalign" -f 4 "$work/unsigned.apk" "$work/aligned.apk"
if [[ "$sign" == 0 ]]; then
    mv "$work/aligned.apk" app/build/outputs/apk/release/TorusAuthenticator-release-unsigned.apk
    exit 0
fi
awk -F= '$1=="storePassword" {print $2}' "$passwords" > "$work/store"
awk -F= '$1=="keyPassword" {print $2}' "$passwords" > "$work/key"
alias="$(awk -F= '$1=="keyAlias" {print $2}' "$passwords")"
"$tools/apksigner" sign --ks "$keystore" --ks-key-alias "$alias" --ks-pass "file:$work/store" \
    --key-pass "file:$work/key" --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true \
    --v4-signing-enabled false --out "$work/signed.apk" "$work/aligned.apk"
"$tools/apksigner" verify --verbose --print-certs "$work/signed.apk"
"$tools/apksigner" verify --min-sdk-version 24 --max-sdk-version 27 "$work/signed.apk"
"$tools/zipalign" -c 4 "$work/signed.apk"
mv "$work/signed.apk" app/build/outputs/apk/release/TorusAuthenticator-release.apk
