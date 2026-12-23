#!/usr/bin/env bash
# Runs inside the Docker build stage: publishes CertCheck for every runtime identifier in $RIDS and writes one
# archive per platform plus SHA256SUMS to /out.
set -euo pipefail

: "${RIDS:?RIDS is required}"
BUNDLE_ID="${BUNDLE_ID:-app.certcheck}"
VERSION="${VERSION:-$(grep -oP '(?<=<Version>)[^<]+' Directory.Build.props | head -n1)}"
: "${VERSION:?could not determine the version}"

project=src/CertCheck.App/CertCheck.App.csproj
icon=src/CertCheck.App/Assets/certcheck.png
stage=/stage
out=/out
mkdir -p "$stage" "$out"

# Numeric-only version for CFBundleVersion (1.2.3-beta -> 1.2.3).
numeric_version="${VERSION%%-*}"

publish() {
    local rid="$1" dest="$2"
    dotnet publish "$project" \
        -c Release -r "$rid" --self-contained true \
        -p:PublishSingleFile=true \
        -p:IncludeNativeLibrariesForSelfExtract=true \
        -p:DebugType=none \
        -p:Version="$VERSION" \
        -o "$dest"

    # The licenses must be in every archive.
    local file
    for file in LICENSE.txt licenses/THIRD-PARTY-NOTICES.txt licenses/SkiaSharp-THIRD-PARTY-NOTICES.txt \
        licenses/DOTNET-LICENSE.txt licenses/DOTNET-THIRD-PARTY-NOTICES.txt; do
        [[ -s "$dest/$file" ]] || { echo "$rid: $file is missing from the publish output" >&2; return 1; }
    done
}

package_windows() {
    local rid="$1" name="CertCheck-$VERSION-$1"
    local dir="$stage/$name"
    publish "$rid" "$dir"
    cp /openssl/* "$dir/"
    (cd "$stage" && zip -qr "$out/$name.zip" "$name")
}

package_linux() {
    local rid="$1" name="CertCheck-$VERSION-$1"
    local dir="$stage/$name"
    publish "$rid" "$dir"
    chmod 755 "$dir/CertCheck"
    tar -C "$stage" --owner=0 --group=0 --numeric-owner -czf "$out/$name.tar.gz" "$name"
}

package_macos() {
    local rid="$1" name="CertCheck-$VERSION-$1"
    local dir="$stage/$name"
    local app="$dir/CertCheck.app"
    local raw="$stage/$rid-publish"
    publish "$rid" "$raw"

    mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
    cp -a "$raw"/. "$app/Contents/MacOS/"
    chmod 755 "$app/Contents/MacOS/CertCheck"
    # Contents/MacOS is for code; signing the app fails on other files there.
    mv "$app/Contents/MacOS/LICENSE.txt" "$app/Contents/MacOS/licenses" "$app/Contents/Resources/"
    png2icns "$app/Contents/Resources/certcheck.icns" "$icon" >/dev/null

    cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>CertCheck</string>
  <key>CFBundleDisplayName</key><string>CertCheck</string>
  <key>CFBundleIdentifier</key><string>$BUNDLE_ID</string>
  <key>CFBundleExecutable</key><string>CertCheck</string>
  <key>CFBundleIconFile</key><string>certcheck</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$numeric_version</string>
  <key>CFBundleVersion</key><string>$numeric_version</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
    (cd "$dir" && zip -qry "$out/$name.zip" CertCheck.app)
}

for rid in $RIDS; do
    echo "=== $rid ==="
    case "$rid" in
        win-*)   package_windows "$rid" ;;
        linux-*) package_linux "$rid" ;;
        osx-*)   package_macos "$rid" ;;
        *) echo "Unsupported runtime identifier: $rid" >&2; exit 1 ;;
    esac
done

(cd "$out" && sha256sum -- * > SHA256SUMS)
echo "=== done ==="
ls -l "$out"
