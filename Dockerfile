# syntax=docker/dockerfile:1.29
#
# Production builds of CertCheck for Windows, macOS and Linux, produced from one Linux container.
# .NET cross-publishes self-contained single-file apps, so no Windows or macOS build host is needed.
#
#   docker build --target artifacts --output type=local,dest=publish/dist .
#
# (or use scripts/publish-docker.ps1 / scripts/publish-docker.sh). Archives and SHA256SUMS land in publish/dist.
#
# OpenSSL: the Windows archive bundles libcrypto/libssl (downloaded here from the Win64 OpenSSL installer by
# Shining Light Productions and verified against a pinned SHA-256). Linux and macOS use the system OpenSSL.
# slproweb.com keeps only the newest build of each OpenSSL branch under /download; when a pinned version
# disappears, pick a current one and its hash from
# https://github.com/slproweb/opensslhashes/blob/master/win32_openssl_hashes.json and pass
# --build-arg OPENSSL_WIN_VERSION=... --build-arg OPENSSL_WIN_SHA256=...

ARG DOTNET_IMAGE=mcr.microsoft.com/dotnet/sdk:10.0

# ---------------------------------------------------------------------------------------------------------------
FROM debian:trixie-slim AS openssl-win
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
ARG OPENSSL_WIN_VERSION=4.1.1
ARG OPENSSL_WIN_SHA256=e3a54837735bdab319ab46de7a3473dca6ad1d8efcec12065b48034557ee6f79

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl innoextract \
 && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL -o /tmp/openssl.exe "https://slproweb.com/download/Win64OpenSSL-${OPENSSL_WIN_VERSION//./_}.exe" \
 && echo "${OPENSSL_WIN_SHA256}  /tmp/openssl.exe" | sha256sum -c - \
 && innoextract --silent --exclude-temp -d /tmp/extracted /tmp/openssl.exe \
 && mkdir /openssl \
 && find /tmp/extracted -type f \( -name 'libcrypto-*-x64.dll' -o -name 'libssl-*-x64.dll' \) -exec cp {} /openssl/ \; \
 && find /tmp/extracted -type f -iname 'license*' -exec cp {} /openssl/OpenSSL-LICENSE.txt \; -quit \
 && [ "$(find /openssl -name '*.dll' | wc -l)" -eq 2 ] \
 && ls -l /openssl

# ---------------------------------------------------------------------------------------------------------------
FROM ${DOTNET_IMAGE} AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends zip icnsutils \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY global.json .editorconfig Directory.Build.props Directory.Packages.props LICENSE THIRD-PARTY-NOTICES.txt ./
COPY src/ src/
COPY docker/package.sh docker/package.sh
COPY --from=openssl-win /openssl /openssl

# Runtime identifiers to build; VERSION defaults to <Version> in Directory.Build.props.
ARG RIDS="win-x64 linux-x64 linux-arm64 osx-arm64 osx-x64"
ARG VERSION=""
ARG BUNDLE_ID="app.certcheck"

RUN --mount=type=cache,target=/root/.nuget/packages \
    RIDS="$RIDS" VERSION="$VERSION" BUNDLE_ID="$BUNDLE_ID" bash docker/package.sh

# ---------------------------------------------------------------------------------------------------------------
FROM scratch AS artifacts
COPY --from=build /out/ /
