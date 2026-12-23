# Installing CertCheck on Windows

Archive: `CertCheck-<version>-win-x64.zip` (Windows 10 / 11 and Windows Server 2016+, 64-bit).

CertCheck is self-contained and portable. .NET and OpenSSL are **already included**; there is nothing to install.

## Install

1. Check the download against `SHA256SUMS`:
   ```powershell
   (Get-FileHash .\CertCheck-1.0.0-win-x64.zip -Algorithm SHA256).Hash
   ```
2. Unblock and extract the archive. Windows marks downloaded files, which makes SmartScreen warn on every launch of
   the exe unless you unblock the zip first:
   ```powershell
   Unblock-File .\CertCheck-1.0.0-win-x64.zip
   Expand-Archive .\CertCheck-1.0.0-win-x64.zip -DestinationPath C:\Tools
   ```
   (or right-click the zip → *Properties* → tick *Unblock* → *Extract All*).
3. Run `CertCheck.exe` from the extracted folder. Optionally pin it to the Start menu or create a shortcut.

## What's in the folder

| File | Purpose |
|---|---|
| `CertCheck.exe` | The application (single file) |
| `libcrypto-*-x64.dll`, `libssl-*-x64.dll` | The bundled OpenSSL, keep them next to the exe |
| `LICENSE.txt`, `licenses` | CertCheck's license (GPL v3) and the notices of the components it contains |
| `OpenSSL-LICENSE.txt` | OpenSSL license (when included in the installer it was taken from) |

## Requirements

* **Microsoft Visual C++ 2015–2022 Redistributable (x64).** OpenSSL's DLLs need it. It is present on almost every
  machine; if CertCheck reports that OpenSSL can't be loaded, install it from
  <https://aka.ms/vs/17/release/vc_redist.x64.exe>.

## Settings and data

Settings and the Mozilla root list (`cacert.pem`) are stored **next to `CertCheck.exe`**, so the folder is portable
(USB stick, network share). If the folder is read-only (for example under `C:\Program Files`), they go to
`%APPDATA%\CertCheck` instead.

## Using a different OpenSSL

Set the `CERTCHECK_OPENSSL_DIR` environment variable to a folder containing `libcrypto-3-x64.dll` / `libssl-3-x64.dll`
(or the `-4-` versions). That folder is searched before the bundled copy.

## Uninstall

Delete the folder, and `%APPDATA%\CertCheck` if it exists.
