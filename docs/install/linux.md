# Installing CertCheck on Linux

Archives: `CertCheck-<version>-linux-x64.tar.gz` (x86-64) and `CertCheck-<version>-linux-arm64.tar.gz` (ARM64).
`uname -m` prints `x86_64` or `aarch64`. A desktop session (X11 or Wayland via XWayland) is required, since CertCheck
is a GUI application.

CertCheck includes .NET but **not OpenSSL**: it uses the OpenSSL 3 or 4 shared libraries installed on the system
(`libssl.so.3` / `libcrypto.so.3`).

## 1. Install the system packages

The build targets glibc distributions. musl-based ones such as Alpine are not supported.

| Distribution | Command |
|---|---|
| Debian / Ubuntu / Mint | `sudo apt install libssl3 libicu-dev libfontconfig1 libx11-6 libice6 libsm6` |
| Fedora / RHEL / Rocky / Alma | `sudo dnf install openssl-libs libicu fontconfig libX11 libICE libSM` |
| openSUSE | `sudo zypper install libopenssl3 libicu fontconfig libX11-6 libICE6 libSM6` |
| Arch / Manjaro | `sudo pacman -S openssl icu fontconfig libx11 libice libsm` |

On Debian 12+, Ubuntu 22.04+, RHEL 9+ and anything newer, OpenSSL 3 is already installed. On older distributions
(Ubuntu 20.04, RHEL 8) install OpenSSL 3 from a backports/EPEL repository, or point `CERTCHECK_OPENSSL_DIR` at a
build elsewhere.

## 2. Install CertCheck

```sh
sha256sum -c --ignore-missing SHA256SUMS            # verify the download
sudo tar -xzf CertCheck-1.0.0-linux-x64.tar.gz -C /opt
sudo ln -s /opt/CertCheck-1.0.0-linux-x64/CertCheck /usr/local/bin/certcheck
certcheck
```

No root access? Extract anywhere, for example `tar -xzf … -C ~/.local/opt`, and run `CertCheck` from there.

### Optional: application menu entry

```sh
mkdir -p ~/.local/share/applications
cat > ~/.local/share/applications/certcheck.desktop <<'EOF'
[Desktop Entry]
Type=Application
Name=CertCheck
Comment=Verify certificates, scan TLS, check DNS and email records
Exec=/opt/CertCheck-1.0.0-linux-x64/CertCheck
Terminal=false
Categories=Network;Utility;
EOF
```

## Settings and data

Settings and the Mozilla root list (`cacert.pem`) are stored next to the executable when that folder is writable (for
example an extraction under your home directory). Under `/opt` (read-only for normal users) they go to
`~/.config/CertCheck`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| "OpenSSL 3.x or 4.x could not be found" | Install the OpenSSL package above, or set `CERTCHECK_OPENSSL_DIR` to the folder with `libcrypto.so.3` and `libssl.so.3`. The sidebar shows the loaded library path. |
| "Couldn't find a valid ICU package installed on the system" | Install `libicu` (table above). |
| Window doesn't open / font errors | Install `fontconfig` and the X11 libraries above. |
| `Permission denied` | `chmod +x CertCheck` |

## Uninstall

```sh
sudo rm -rf /opt/CertCheck-1.0.0-linux-x64 /usr/local/bin/certcheck
rm -rf ~/.config/CertCheck ~/.local/share/applications/certcheck.desktop
```
