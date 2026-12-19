#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export MACOSX_DEPLOYMENT_TARGET=13.0
export GOCACHE="$PWD/build/go-cache"
mkdir -p build
out="$PWD/build"
derived=build/DerivedData
suffix=-beta-dev
timestamp=--timestamp=none
if [[ "${1:-}" == --release ]]; then
    out="${2:?缺少发行构建目录}"
    derived=build/ReleaseDerivedData
    suffix=-beta
    timestamp=--timestamp
    set -- CODE_SIGN_STYLE=Manual "CODE_SIGN_IDENTITY=${SIGN_IDENTITY:?}" \
        "PROVISIONING_PROFILE_SPECIFIER=${3:?缺少发行描述文件}" OTHER_CODE_SIGN_FLAGS=--timestamp
else
    go run ./tools/protocolgen
fi
# The internal build environment supplies the product version. Without it the project defaults apply.
if [[ -n "${MACKMS_VERSION:-}${MACKMS_BUILD:-}" ]]; then
    if ! [[ "${MACKMS_VERSION:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "${MACKMS_BUILD:-}" =~ ^[0-9]+$ ]]; then
        echo 'MACKMS_VERSION 应为 x.y.z，MACKMS_BUILD 应为整数，且需同时提供' >&2
        exit 1
    fi
    set -- "$@" "MARKETING_VERSION=$MACKMS_VERSION" "CURRENT_PROJECT_VERSION=$MACKMS_BUILD"
fi
identity="${SIGN_IDENTITY:-Apple Development}"
team="${DEVELOPMENT_TEAM:-}"
if [[ -z "$team" ]]; then
    team=$(security find-certificate -c "$identity" -p | openssl x509 -noout -subject -nameopt multiline | awk -F'= ' '/organizationalUnitName/{print $2}')
fi
if ! [[ "$team" =~ ^[A-Z0-9]{10}$ ]]; then
    echo '请指定 DEVELOPMENT_TEAM 和 SIGN_IDENTITY（Apple Development）' >&2
    exit 1
fi
base="dev.machms.$team"
bundle="$out/MacKMS.app"
app="$bundle/Contents"
mkdir -p "$app/MacOS" "$app/Library/LaunchAgents" "$app/Helpers" "$app/Resources"
iconset="$out/AppIcon.iconset"
mkdir -p "$iconset"
for size in 16 32 128 256 512; do
    pixels=$((size * 2))
    sips -z "$size" "$size" macos/Resources/AppIcon.png \
        --out "$iconset/icon_${size}x${size}.png" >/dev/null
    sips -z "$pixels" "$pixels" macos/Resources/AppIcon.png \
        --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$app/Resources/AppIcon.icns"
mkdir -p "$app/Resources/Interceptors"
install -m 644 macos/Resources/Interceptors/{read_only,allowlist}.py "$app/Resources/Interceptors/"
install -m 755 scripts/install-mkms.sh "$app/Resources/install-mkms.sh"

# Provisioning is only requested when explicitly passed on the command line.
xcodebuild -project macos/KMS.xcodeproj -scheme kmsd -configuration Release \
    -destination "platform=macOS,arch=$(uname -m)" -derivedDataPath "$derived" \
    DEVELOPMENT_TEAM="$team" "$@" -quiet build
ditto "$derived/Build/Products/Release/kmsd.app" "$app/Helpers/kmsd.app"
daemon_info="$app/Helpers/kmsd.app/Contents/Info.plist"
version=$(plutil -extract CFBundleShortVersionString raw "$daemon_info")
build_number=$(plutil -extract CFBundleVersion raw "$daemon_info")
swiftc -module-cache-path build/ModuleCache -target "$(uname -m)-apple-macos13.0" \
    -O -parse-as-library -o "$app/MacOS/MacKMS" macos/Shared/*.swift macos/App/*.swift
go build -trimpath -ldflags="-X main.buildVersion=$version$suffix" -o "$app/Helpers/mkms" .
go build -trimpath -o "$app/Helpers/kms-proxy" ./cmd/kms-proxy

# Bundle dependency notices with the SQL parser in both builds.
notices="$app/Resources/SQL-Licenses"
mkdir -p "$notices"
for module in github.com/bytebase/parser github.com/antlr4-go/antlr/v4 golang.org/x/exp golang.org/x/text; do
    install -m 644 "$(go list -m -f '{{.Dir}}' "$module")/LICENSE" "$notices/${module//\//-}.txt"
done
# The Trino grammar carries the Apache 2.0 license.
install -m 644 "$(go list -m -f '{{.Dir}}' github.com/aws/aws-sdk-go-v2)/LICENSE.txt" "$notices/Apache-2.0.txt"

# The stdio server is compiled into mkms. Keep its dependency notices in
# the application alongside those for the worker's parser.
notices="$app/Resources/MCP-Licenses"
mkdir -p "$notices"
for module in github.com/modelcontextprotocol/go-sdk github.com/google/jsonschema-go \
    github.com/segmentio/{asm,encoding} github.com/yosida95/uritemplate/v3 \
    golang.org/x/{crypto,oauth2,sync,sys,time}; do
    install -m 644 "$(go list -m -f '{{.Dir}}' "$module")/LICENSE" "$notices/${module//\//-}.txt"
done

bash scripts/build-python.sh "$app" "$identity" "$team" "$timestamp"

cat > "$app/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleName</key><string>MacKMS</string>
<key>CFBundleDisplayName</key><string>MacKMS</string>
<key>CFBundleIdentifier</key><string>$base.gui</string>
<key>CFBundleExecutable</key><string>MacKMS</string>
<key>CFBundleIconFile</key><string>AppIcon.icns</string>
<key>CFBundleVersion</key><string>$build_number</string>
<key>CFBundleShortVersionString</key><string>$version</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>MacKMSVersion</key><string>$version$suffix</string>
<key>CFBundleDevelopmentRegion</key><string>en</string>
<key>CFBundleLocalizations</key><array><string>en</string><string>zh-Hans</string></array>
<key>LSMinimumSystemVersion</key><string>13.0</string>
</dict></plist>
PLIST
cat > "$app/Library/LaunchAgents/kmsd.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>$base.kmsd</string>
<key>BundleProgram</key><string>Contents/Helpers/kmsd.app/Contents/MacOS/kmsd</string>
<key>MachServices</key><dict>
<key>$base.kmsd.cli</key><true/>
<key>$base.kmsd.gui</key><true/>
</dict>
<key>LimitLoadToSessionType</key><string>Aqua</string>
</dict></plist>
PLIST

sign=(codesign --force --options runtime --sign "$identity" "$timestamp")
"${sign[@]}" --identifier "$base.cli" "$app/Helpers/mkms"
"${sign[@]}" --identifier "$base.proxy" "$app/Helpers/kms-proxy"
"${sign[@]}" "$bundle"
codesign --verify --deep --strict "$bundle"
for role in gui cli proxy python kmsd; do
    case "$role" in
        gui) file="$bundle" ;;
        cli) file="$app/Helpers/mkms" ;;
        python) file="$app/Helpers/kms-python" ;;
        proxy) file="$app/Helpers/kms-proxy" ;;
        kmsd) file="$app/Helpers/kmsd.app" ;;
    esac
    codesign --verify --strict -R="anchor apple generic and certificate leaf[subject.OU] = \"$team\" and identifier \"$base.$role\" and ! (entitlement[\"com.apple.security.get-task-allow\"] exists)" "$file"
done
echo "已构建并验签 MacKMS.app ($version$suffix)"
