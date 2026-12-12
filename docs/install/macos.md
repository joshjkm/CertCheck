# Installing CertCheck on macOS

Archives: `CertCheck-<version>-osx-arm64.zip` (Apple Silicon) and `CertCheck-<version>-osx-x64.zip` (Intel).
Requires macOS 13 (Ventura) or later. Not sure which Mac you have?  `uname -m` prints `arm64` or `x86_64`.

CertCheck.app includes .NET but **not OpenSSL**: it uses the OpenSSL 3 or 4 installed on the Mac.

## 1. Install OpenSSL

```sh
brew install openssl@3
```

CertCheck finds Homebrew's OpenSSL automatically (`/opt/homebrew/opt/openssl@3/lib` on Apple Silicon,
`/usr/local/opt/openssl@3/lib` on Intel). For OpenSSL somewhere else, set `CERTCHECK_OPENSSL_DIR` to the folder that
contains `libcrypto.3.dylib` and `libssl.3.dylib` (or the `.4.` versions).

macOS's built-in `libcrypto` is LibreSSL and is **not** used.

## 2. Install the app

1. Verify the download against `SHA256SUMS`:
   ```sh
   shasum -a 256 CertCheck-1.0.0-osx-arm64.zip
   ```
2. Unzip it and drag **CertCheck.app** to `/Applications` (or `~/Applications`).
3. Open it. If the build is signed and notarized, it just opens.

### If the build is not signed or notarized

Release builds from the Docker pipeline are **unsigned**. macOS will refuse to open a downloaded unsigned app
("CertCheck is damaged" / "cannot be opened because the developer cannot be verified"). Either sign and notarize it
(see below), or for a build you trust, remove the download quarantine flag once:

```sh
xattr -dr com.apple.quarantine /Applications/CertCheck.app
```

On Apple Silicon an executable must carry at least an ad-hoc signature to run at all. If it's killed immediately on
launch, apply one:

```sh
codesign --force --deep --sign - /Applications/CertCheck.app
```

## Signing and notarizing a release (maintainers)

The archive contains an unsigned `CertCheck.app` with a placeholder bundle id (`app.certcheck`; override at build time
with `-BundleId` / `BUNDLE_ID`). On a Mac with your Developer ID certificate:

```sh
unzip CertCheck-1.0.0-osx-arm64.zip && cd CertCheck-1.0.0-osx-arm64
codesign --force --options runtime --timestamp --deep \
         --sign "Developer ID Application: Your Name (TEAMID)" CertCheck.app
ditto -c -k --keepParent CertCheck.app CertCheck-signed.zip
xcrun notarytool submit CertCheck-signed.zip --keychain-profile "notary-profile" --wait
xcrun stapler staple CertCheck.app
```

.NET apps normally need hardened-runtime entitlements for JIT and unsigned executable memory. Sign with an
entitlements file (`--entitlements`) containing `com.apple.security.cs.allow-jit`,
`com.apple.security.cs.allow-unsigned-executable-memory` and `com.apple.security.cs.disable-library-validation`.

## Settings and data

Settings, the Mozilla root list (`cacert.pem`), CCADB's CAA identifiers and the Public Suffix List
(`public_suffix_list.dat`) are saved in `~/Library/Application Support/CertCheck` (or `~/.config/CertCheck` if that
can't be written). Nothing is written inside `CertCheck.app`, so its code signature stays valid. Settings that earlier versions saved inside the app bundle or in
`~/.config/CertCheck` are carried over automatically.

Earlier versions could write `CertCheck.settings.json`, `cacert.pem` and `ccadb-caa-identifiers.csv` into
`CertCheck.app/Contents/MacOS` when `/Applications` was writable. If `codesign --verify --strict` reports extra files,
start the new version once (so the settings are carried over), then reinstall the app or delete those files from the
bundle.

A `CertCheck` executable that isn't inside an app bundle (e.g. a raw `dotnet publish` folder) is portable, like on
Linux: its settings and data are kept next to it when that folder is writable.

## Uninstall

Delete `CertCheck.app`, `~/Library/Application Support/CertCheck` and, if it exists, `~/.config/CertCheck`.
