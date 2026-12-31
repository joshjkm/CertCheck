# CertCheck

A desktop SSL/TLS certificate, web redirect and DNS toolkit (C#, .NET 10, Avalonia 12). All cryptography is done with
the **OpenSSL** library (3.x or 4.x), so results match what `openssl` and other OpenSSL-based projects report. Every
host name CertCheck connects to or looks up is resolved by its own DNS client, never by the operating system's resolver
(see [DNS resolution](#dns-resolution)).

| Tool | What it does |
|---|---|
| **Verify & Build PFX** | Paste or open a certificate, its CA chain and the private key, in any order or combination. CertCheck confirms the key matches the certificate (modulus / public key), links every certificate to its issuer by name **and signature**, detects missing, wrong, extra, duplicate and out-of-order certificates, can download missing intermediates (AIA), checks with the CA that nothing has been revoked (OCSP / CRL, on request), and builds a verified PFX with the key, certificate and chain in the correct order. |
| **Scan Website** | Connects to `host[:port]` with OpenSSL and checks exactly what the server sends: host name match, validity, revocation (OCSP / CRL), chain order, missing intermediates, unnecessary roots, trust, enabled TLS versions (1.0–1.3), cipher and OCSP stapling (the stapled response is validated), whether the domain's CAA records allow the CA that issued the certificate (so the next renewal isn't refused), and whether the host name validates with DNSSEC. Builds a corrected chain when an intermediate is missing (not when the downloaded certificates break a path length limit). |
| **Scan List** | Scans a saved list of `host[:port]` targets at once and shows expired, expiring, chain and connection problems at a glance: hosts that couldn't be scanned first, then the rest by days left until the certificate expires, soonest first. Opening a row shows the full Scan Website result. |
| **Key & CSR** | Generates an RSA (2048/3072/4096) or ECDSA (P-256/P-384) key and a SHA-256 CSR with Subject Alternative Names (DNS names, wildcards, IP addresses; internationalized names in punycode, in the Common Name too), saved with a consistent naming scheme. |
| **Redirect Check** | Requests a URL and follows each redirect one request at a time: 3xx status and Location header, permanent vs. temporary, HTTP → HTTPS, loops, downgrades back to HTTP, the certificate of every HTTPS server (OpenSSL, like Scan Website), HSTS, and whether the chain ends at the URL you expect. **Connect to** an IP address or host name to test a redirect on a server DNS doesn't point to yet. |
| **Email** | Checks a domain's mail records: MX, SPF (syntax, includes, the 10-lookup limit), DMARC (policy, inheritance from the organizational domain per the Public Suffix List, external report authorization), DKIM (key size measured by OpenSSL, revoked / test keys, common selectors), MTA-STS (policy downloaded over HTTPS and compared with the MX hosts) and TLS-RPT, DNSSEC (the MX records validated from the root) and DANE (each mail server's TLSA records); then connects to every mail server address on port 25 and checks STARTTLS, the certificate and whether it matches the TLSA records (mail server TLS), and on the submission ports 587 (STARTTLS) and 465 (TLS) that mail clients use. |
| **DNS Lookup** | Any record type (A, AAAA, CNAME, MX, TXT, NS, SOA, SRV, CAA, PTR, DS, DNSKEY, TLSA) or the common set at once; reverse lookups for IP addresses; recursion, TCP and DNSSEC (DO) options; response code, AA / RA / AD flags, TTLs and timing; with DNSSEC ticked, CertCheck also validates each answer itself (**Open in DNSSEC** for the details); compare a server's answers with this computer's resolver. |
| **DNSSEC** | Validates a name with DNSSEC on its own, from the root trust anchors, without trusting a resolver's AD flag: DS ↔ DNSKEY at every zone cut, every signature, CNAME / DNAME chains, wildcard answers and NSEC / NSEC3 proofs of non-existence. Shows the chain of trust zone by zone (DS records and what they match, keys, signatures) and, when validation fails, the link that breaks it and what to change; also what will break soon (signatures about to expire, stale DS, SHA-1, NSEC3 iterations, signed zones without DS, pending CDS). Checks every name server of the zone directly too: lame servers, a secondary serving old data or expired signatures, servers without the key the DS points to, different serials or keys, NS records that differ between the parent and the zone, no TCP. |

The DNS-based pages can query a specific **DNS server** (IP address, `ip:port`, `[IPv6]:port` or a host name) to
confirm it answers correctly; leave it empty to use the DNS servers configured on this computer. Recently used servers
are remembered and shared by all of them.

![Verify & Build PFX](docs/screenshots/verify-ok.png)

<details>
<summary>More screenshots</summary>

![Missing intermediate](docs/screenshots/verify-missing-intermediate.png)
![Revoked certificate](docs/screenshots/verify-revoked.png)
![Website scan](docs/screenshots/scan-misconfigured.png)
![Redirect check](docs/screenshots/redirect-result.png)
![Email](docs/screenshots/email-result.png)
![DNS lookup](docs/screenshots/dns-result.png)
![DNSSEC](docs/screenshots/dnssec-result.png)
![Key & CSR](docs/screenshots/generate-result.png)
![Dark theme](docs/screenshots/verify-ok-dark.png)

</details>

## Quick start (Windows)

```powershell
# Run from source (needs the .NET 10 SDK and OpenSSL, see below)
dotnet run --project src/CertCheck.App

# Self-contained build into .\publish\win-x64 (CertCheck.exe + libcrypto/libssl DLLs)
.\scripts\publish-win.ps1
```

The published folder runs on machines without .NET or OpenSSL installed. OpenSSL's DLLs need the
Microsoft Visual C++ 2015–2022 runtime, which is present on almost every Windows machine.

## Release builds for Windows, macOS and Linux (Docker)

With Docker (Linux containers) as the only prerequisite:

```powershell
.\scripts\publish-docker.ps1          # or: ./scripts/publish-docker.sh
```

This writes to `publish\dist`: `CertCheck-<version>-win-x64.zip`, `-linux-x64.tar.gz`, `-linux-arm64.tar.gz`,
`-osx-arm64.zip`, `-osx-x64.zip` and `SHA256SUMS`. The Windows archive bundles the OpenSSL DLLs (downloaded from the
Win64 OpenSSL installer and checked against a pinned SHA-256; see the `Dockerfile` for how to change the version).
Linux and macOS builds use the system OpenSSL. The macOS archives hold an **unsigned** `CertCheck.app`; sign and
notarize it yourself. Every archive includes CertCheck's license (`LICENSE.txt`) and the notices of the components it
contains (`licenses`); in the macOS app they are in `Contents/Resources`. Options: `-Rids` to build a subset, `-BundleId` for the macOS bundle id.

**GitHub releases:** publishing a release on GitHub runs `.github/workflows/release.yml`, which builds the same
archives with the same Docker build and attaches them, with `SHA256SUMS`, to the release. The release's tag sets the
version (`v1.2.3` or `1.2.3`; pre-release tags such as `v1.3.0-rc.1` work too): it names the archives and is stamped
into the app, so `Directory.Build.props` only sets the version of local builds. Nothing is attached unless the whole
test suite passes, on Linux and on Windows with the OpenSSL DLLs the Windows archive bundles. When the pinned OpenSSL
installer is no longer downloadable, the run stops early and says how to update the pin in the `Dockerfile`. To build
and test the archives without a release, run the workflow by hand (Actions → Release → Run workflow); they are then
kept as a workflow artifact for 14 days.

Install guides: [Windows](docs/install/windows.md), [macOS](docs/install/macos.md), [Linux](docs/install/linux.md).

**Portable:** settings are kept in `CertCheck.settings.json` next to `CertCheck.exe`, so the folder can be copied to
a USB stick or network share and keeps its settings. That includes the window size, position and maximized state,
the theme, the output folder, organization fields, PFX options, recent scan targets, the saved Scan List with its two options and recently used DNS servers. No
keys or passwords are stored. A saved position that would put the title bar off-screen (another computer, or a monitor that's been
removed) is ignored and the window is centered, sized to fit the screen. If the program folder is read-only
(e.g. under `Program Files`), settings are saved to `%APPDATA%\CertCheck\settings.json` instead, and read from there
at the next start. Several copies running at the same time can share the file: each saves only the settings changed in it.
A setting that can't be read (e.g. from a later version) gets its default without losing the others; a file that isn't
valid JSON is kept as `CertCheck.settings.json.bad` when it is replaced.
On macOS, nothing is ever written inside `CertCheck.app` (that would break its code signature): settings, `cacert.pem`,
the CCADB list and the Public Suffix List are kept in `~/Library/Application Support/CertCheck` (see
[macOS](docs/install/macos.md)).

**Mozilla root list:** CertCheck keeps a copy of curl's CA bundle (`cacert.pem`, Mozilla's list of public roots,
from <https://curl.se/ca/cacert.pem>) next to `CertCheck.exe`, or in `%APPDATA%\CertCheck` when the program
folder is read-only. At startup, in the background, it is downloaded when missing and checked again when the last
check is more than 30 days old. The check is a conditional request (`If-Modified-Since` with the bundle's
"Certificate data from Mozilla as of" date), so an unchanged bundle isn't downloaded again; curl publishes a new one
only when Mozilla's list changes. A download that isn't a valid bundle (e.g. a proxy's sign-in page) never replaces
the local copy. The sidebar shows the list's date; hover the engine box for the file and the last check.

**CCADB CAA identifiers:** for the CAA check, CertCheck keeps a copy of CCADB's "List of CAA Identifiers"
(`ccadb-caa-identifiers.csv`, from <https://ccadb.my.salesforce-sites.com/ccadb/AllCAAIdentifiersReportCSVV2>: the CAA
domain names each publicly trusted CA recognizes, about 1 MB) in the same folder as `cacert.pem`. At startup, in the
background, it is downloaded when missing or a week old (CCADB builds the report on every request, so there is no
conditional request). A download that isn't the report, or has far fewer rows than expected, never replaces the local
copy. It is only used to match CAA records, never to decide trust. Hover the engine box for its state.

**Public Suffix List:** DMARC finds a domain's organizational domain with the [Public Suffix List](https://publicsuffix.org/)
(the suffixes anyone can register names under, such as `com`, `co.uk` or `github.io`). A copy is built in, so the
check works offline; CertCheck also keeps `public_suffix_list.dat` (from
<https://publicsuffix.org/list/public_suffix_list.dat>, about 350 KB) in the same folder as `cacert.pem`, downloaded at
startup in the background when missing or a week old. A download that isn't the list, or has far fewer rules than
expected, never replaces the copy in use. Hover the engine box for its state.

**Updates:** at startup, in the background, CertCheck asks GitHub for its latest release. When that is newer than the
running version, a banner offers it: **Download** opens the archive for this platform in the browser, **Later** hides the
banner until the next start, and **Skip this version** hides it until there is a newer release. CertCheck never downloads
or installs an update itself, and pre-releases aren't offered. To update a portable copy and keep its settings, close
CertCheck and copy the new files over the old ones. To turn the check off, close CertCheck and set `"CheckForUpdates": false`
in the settings file. Hover the engine box for the outcome of the last check.

## Requirements

* **.NET 10 SDK** to build (`global.json` pins the 10.0 SDK band).
* **OpenSSL 3.0+ or 4.x shared libraries.** CertCheck looks for them in this order:
  1. The folder in the `CERTCHECK_OPENSSL_DIR` environment variable.
  2. The application folder (Windows builds copy `libcrypto-*-x64.dll` / `libssl-*-x64.dll` there automatically
     from `C:\Program Files\OpenSSL-Win64\bin` when it exists; override with `-p:OpenSslBinDir=<folder>` or
     disable with `-p:BundleOpenSsl=false`).
  3. The system library path (`PATH`, `ld.so` cache).
  4. Well-known locations: `C:\Program Files\OpenSSL-Win64\bin`, `C:\Program Files\OpenSSL\bin`, Homebrew, `/usr/local/lib`.

  The loaded version is shown at the bottom of the sidebar (hover for the exact path). If OpenSSL is not found,
  the app explains how to install it.

## What is checked

**Certificates and chain**
* Leaf is identified by the private key (or as the certificate that issues nothing else); order of input does not matter.
* Each link is verified by issuer name, **signature** (`X509_verify`) and AKID/SKID. A CA certificate with the right
  name but the wrong key (renewed / re-keyed / cross-signed version) is reported as a *wrong intermediate*.
* Path length limits: a CA certificate whose Basic Constraints `pathlen` allows fewer intermediate CA certificates
  below it than the chain has is an error, naming the certificates that count (self-issued key-rollover certificates
  don't, as in RFC 5280 and OpenSSL; when only that keeps a chain within a limit, it is a warning, because Firefox and
  Go count them). A root's limit counts, as OpenSSL, Windows and Firefox enforce it, and for a supplied root it is the
  limit of the copy clients trust (this computer's, else Mozilla's). When several supplied certificates could be the
  issuer, every way up is tried and a path that breaks a limit isn't chosen, whatever the order. Of the paths that lead
  to an equally trusted root, one without expired or explicitly distrusted certificates is chosen (e.g. the renewed
  version of an expired intermediate), then the one valid longest. A trusted root still
  ends the chain (trusted-first, as OpenSSL does); if it breaks a limit, the error names a usable cross-signed copy that
  clients which try other paths can build the chain through instead. A cross-signed path that breaks a limit, or
  another version of a CA in the chain that would (e.g. a re-issued intermediate with a lower `pathlen`), is a warning
  and is left out of exports and revocation checks. In Verify, OpenSSL's cross-check is given the chain CertCheck
  exports, so a certificate left out of exports doesn't change it; for a server, it gets what the server sends, in order.
* Missing intermediates (with the AIA download URL), unrelated, duplicate and cross-signed extra certificates. An extra
  CA certificate with the name of one in the chain but another key (re-keyed) is a warning: no client can use it.
* Cross-signed roots: when a CA moves to a new root, servers send the new root cross-signed by the older one
  (e.g. GoDaddy: *GoDaddy TLS Root CA - R1* cross-signed by *Go Daddy Root Certificate Authority - G2*). The chain is
  built trusted-first like modern clients, so on a computer that trusts the new root it ends there. The cross-signed
  copy and the certificates above it are then shown as a separate *cross-signed path*, not as unrelated certificates,
  with the root it leads to and whether that root is trusted here (asking Windows, like for the chain's own root) or
  in Mozilla's list. When this computer trusts the new root but Mozilla's list doesn't have it yet, CertCheck says
  that Firefox, curl and Linux still trust the chain through the cross-signed copy. Exports (PFX, PEM, Copy chain,
  Scan's corrected chain and *Send to Verify*) keep the cross-signed copy after the intermediates, so the server goes
  on sending it, but only a copy that leads to a root in Mozilla's list, or to one this computer trusts when the
  chain's own root isn't in that list (a private CA); with several, the one in Mozilla's list wins. A copy that leads
  to a root nobody is known to trust, or an expired or not-yet-valid cross-signed path, is left out of exports (and is
  a warning when a server sends it), because older clients (e.g. OpenSSL 1.0.x) build the chain through it and fail.
  *Include the root* adds the root that cross-signed the exported copy, and the option names it.
  If this computer trusts only the older root, the chain is built through the cross-signed copy whatever the order
  the certificates were supplied in (as long as the copy is within its path length limits). If it trusts neither, the
  chain ends at the new root when Mozilla's list has it, unless that root has expired, is distrusted or breaks its path
  length limit and the copy leads to a better one. A server that sends the untrusted new root *before* the copy gets a warning,
  because OpenSSL-based clients take the first one and fail. A copy of an intermediate signed by a CA higher up in the
  same chain is followed through the chain to its root. A copy counts as cross-signed when the chain's own issuer didn't
  sign it, even if both issuers have the same name. A cross-signed copy of an intermediate isn't exported by default. When
  only that copy leads to a root in Mozilla's list (e.g. the chain ends at a private root), CertCheck says which clients
  need it, and Verify offers to include it in exports. It then goes before the chain's own version, because OpenSSL-based
  clients use the first one they are sent; those that trust only the private root then reject the chain. Its revocation is
  checked too, and a revoked copy blocks exports while the option is on. Scan's corrected chain keeps such a copy when the
  server sends it, in the server's order. On the Scan page, a root the server doesn't send appears
  directly below the certificate it issued (also for a cross-signed path), ahead of a cross-signed path. An
  "issued by" line connects two cards only when the lower one really issued the upper one.
* Order: input order vs. correct order (fixed automatically on export); for servers, wrong order is a warning.
* Root handling: roots normally aren't sent; the chain is anchored in this computer's trusted roots (Windows
  certificate store / system CA bundle / macOS keychain), minus the certificates in the "Disallowed" (explicitly
  distrusted) store. A supplied root that is not trusted is reported (private CA), and verification is repeated
  trusting it.
* Roots Windows hasn't downloaded yet: Windows keeps only part of Microsoft's root program on disk and downloads
  the rest the first time a chain needs one. When a chain stops at an issuer that isn't among the loaded roots, or
  continues through a supplied cross-signed copy of a root in Mozilla's list, CertCheck asks the Windows chain engine
  for it: first about the matching root in Mozilla's list, if there is one
  (Windows only checks it against Microsoft's list, no AIA download), then about the certificate itself (Windows
  may follow its AIA address). Either way Windows may contact Windows Update, as it does for any program that
  checks a certificate, and the "Turn off Automatic Root Certificates Update" policy applies. If Windows confirms
  the root, CertCheck adds it; OpenSSL still does every check. Asking about Mozilla's copy first matters when a
  CA's AIA address serves a cross-signed root (Amazon, Let's Encrypt ISRG Root X2): from the certificate alone,
  Windows would anchor at the older cross-signing root and the issuer would be reported as missing. Each
  certificate is looked up at most once every 5 minutes, with a 5-second limit per download; analyses that need the
  same lookup at the same time share it. An analysis waits at most 15 seconds (and stops waiting when it is replaced
  or a scan is cancelled); a slower lookup finishes in the background and later analyses use its answer.
* Cross-check with Mozilla's root list (when the bundle is available, on every platform). It is never a trust
  anchor by itself: a chain counts as trusted only when this computer trusts its root.
  * Trusted root that is also in Mozilla's list: said so in the "Chains to trusted root" result.
  * Trusted root that isn't in Mozilla's list: info. Firefox, curl, most Linux systems and many API clients won't
    trust the chain unless the root is installed on them, which is expected for a private / internal CA.
  * Root that this computer doesn't trust but Mozilla's list has (e.g. Windows is offline or root updates are
    turned off): the chain is completed with Mozilla's copy (shown as "From Mozilla's root list") and reported as
    a warning, "Root not trusted on this computer", instead of an error or a missing intermediate. OpenSSL's
    verification is repeated trusting Mozilla's copy of that root.
  * Root that this computer explicitly distrusts (in the "Disallowed" store), even if Mozilla's list still has it:
    error, "Root explicitly distrusted on this computer". Verification isn't repeated trusting it.
  * Root that Windows trusts for other purposes only (e.g. code signing), for a server certificate: error, "Root not
    trusted for TLS servers on this computer".
  * Server certificate or intermediate that this computer explicitly distrusts: error, "Certificate explicitly
    distrusted on this computer", even when the chain ends at a trusted root.
  * Root certificates in the chain get an "In / Not in Mozilla's root list" badge.
* Expired, not-yet-valid and expiring-within-30-days certificates; SHA-1/MD5 signatures (RSA-PSS too); RSA < 2048 bits;
  issuers that aren't CAs or may not sign certificates (or, for a server certificate, whose EKU doesn't allow TLS
  servers); leaf without SANs or without the TLS server EKU.
* Host names (RFC 6125 rules via `X509_check_host` / `X509_check_ip_asc`).
* An independent cross-check with OpenSSL's own path builder and verifier (`X509_verify_cert`).

**Private key**
* `EVP_PKEY_eq` + `X509_check_private_key`, a pairwise consistency check, and side-by-side
  **modulus MD5** values identical to `openssl x509 -noout -modulus -in cert.crt | openssl md5` (RSA), plus
  public key SHA-256 for every key type.
* PKCS#8, encrypted PKCS#8 and traditional RSA/EC keys (encrypted keys prompt for the passphrase). A key encrypted with an
  old cipher that OpenSSL no longer enables (DES, RC2) is reported with the command that converts it.

**Revocation (OCSP / CRL)**
* Checked like a client does: the OCSP response stapled by the server (website scan), then the OCSP responder in the
  certificate, then its CRL and delta CRL ("Freshest CRL", used by Active Directory Certificate Services; named in
  the certificate or in the CRL). Every
  certificate in the chain is checked except the root (or another certificate this computer trusts directly, where
  the chain ends). The cross-signed copy exports include is checked as well (for a website scan, every usable copy
  the server sends: current and within its path length limits), against the CA that cross-signed it (in the GoDaddy example,
  R1 against G2's CRL); a CRL needed twice is downloaded once. If the copy has been revoked, clients that build the chain through it refuse the chain,
  so it is an error and blocks exports that would include it. Results are kept per certificate while the inputs
  change, and are matched to where each certificate is now, so a revoked copy that moves into the chain still
  blocks exports. A certificate found revoked stays so when a later check can't reach the CA; only a good answer lifts it.
* Every answer is validated with OpenSSL before it is believed:
  * OCSP: signed by the issuing CA or by a delegated responder certificate the CA issued with the OCSP-signing EKU,
    about this exact certificate, and current (thisUpdate / nextUpdate, 5 minutes clock tolerance; a
    "good" answer without a nextUpdate may be at most 7 days old).
  * CRL: published and signed by the issuing CA, and not past its next update.
  * An out-of-date "good" answer is not trusted. A certificate listed as revoked counts as revoked even on an old CRL.
* Reported as: revoked = error (with date and reason; also blocks PFX export), CA unreachable or answer invalid =
  warning (each attempt is listed), no OCSP/CRL address in the certificate = info.
* Verify page: only runs when you click **Check revocation**; otherwise the only network traffic is the Windows
  root lookup described under *Root handling* (and the monthly bundle and weekly CCADB and Public Suffix List checks at
  startup). Scan page: **Check revocation** option, on by default. An invalid stapled response is reported (Firefox
  rejects them).
* OCSP requests are HTTP POSTs without a nonce, like browsers and Windows send (some Microsoft Online Responders reject
  nonces). LDAP CRL addresses are skipped.
* OCSP and CRL requests, like AIA downloads and the Mozilla root list, CCADB and Public Suffix List downloads, use the
  system proxy and answer its sign-in challenge (Negotiate / NTLM) with the signed-in user's credentials.

**Inputs** — PEM (any mix, tolerant of CRLF, indentation and unwrapped base64), DER `.cer/.crt`, PKCS#7
`.p7b/.p7c` (PEM or DER), and drag & drop of files.

**Website scan** — TLS handshake through OpenSSL over a normal socket (memory BIOs), SNI override for scanning
by IP, separate handshakes per protocol version, OCSP stapling, and an automatic legacy retry so certificates on
servers that only speak TLS 1.0/1.1 can still be inspected (reported as an error).

**CAA** (Scan Website) — After a scan, CertCheck finds the CAA records that apply to each DNS name in the certificate
(RFC 8659: the name, then its parents up to the top-level domain; a CNAME's target when it has CAA records; `issuewild`
for wildcard names when published) and checks that they allow the CA that issued it. The CA is identified by the
certificate's Authority Key Identifier in CCADB's list, so it works even when the server doesn't send the intermediate.
CAs only check CAA when they issue, so a CA that isn't allowed is a warning about the next renewal, not about the
certificate in use; the finding says which record to add. Also reported: no CAA records (info), `issue ";"` or a critical
property CAs don't know (no CA may issue), values that don't follow RFC 8659's syntax (they allow no CA), `accounturi` / `validationmethods` limits (shown, not
verifiable), and lookups that fail (CAs may refuse to issue). Certificates from private CAs are skipped (CAA only binds
public CAs). At most 50 names per certificate are checked; queries go to this computer's DNS servers. Not run for Scan
List rows until a row is opened.

**Scan list** — The hosts are scanned in parallel, at most 6 at a time, each like a website scan with the page's two
options (TLS version tests and revocation) and the same 10-second timeout per connection, so a host that doesn't answer
doesn't hold up the others. A connection that keeps sending data without finishing is stopped after 60 seconds. Hosts that couldn't be scanned are listed first, then the rest by days left until the
certificate expires, soonest first (hosts whose scan was cancelled come last). Only the list (comments included) and the
two options are saved, nothing else: the results stay in memory until the list is scanned again or the app closes, and
there is no history.

**DNSSEC**
* CertCheck validates itself (RFC 4033–4035, 5155, 6840), starting from the root zone's trust anchors (KSK-2017, key tag
  20326, and KSK-2024, key tag 38696, from IANA's `root-anchors.xml`; a root key CertCheck doesn't know is reported). Every
  zone on the way is checked: its DS records at the parent must match a DNSKEY that signs the zone's key set; every
  signature is verified with OpenSSL (RSA/SHA-1, RSA/SHA-256, RSA/SHA-512, ECDSA P-256 and P-384, Ed25519, Ed448) over the
  record data exactly as sent; negative answers need valid NSEC or NSEC3 proofs (including wildcards, empty
  non-terminals and opt-out); a zone without DS must be proven unsigned by its parent. A zone whose signatures OpenSSL
  can't verify on this computer (RSA/SHA-1 where the system's crypto policy disables it) is **not checked**, unless its
  signatures with another algorithm decide.
* Results: **secure**; **not signed** (info: fine if you don't use DNSSEC); **validation fails** (error: validating
  resolvers answer SERVFAIL; the finding names the zone, key tag or record at fault, e.g. "DS 42069 at org matches no
  DNSKEY of dnssec-failed.org"); **not checked** (warning: CertCheck couldn't get or check the data. Never reported as a
  failure).
* Also reported, for zones below the top-level domains: signatures that expire within 3 days (and have used most of
  their validity, so online signers' short-lived signatures don't count), signatures that expire before cached copies,
  RSA/SHA-1 and unsupported algorithms, SHA-1-only DS, stale DS records, an algorithm that doesn't sign everything (a
  rollover done in the wrong order), RSA keys under 2048 bits, revoked keys, NSEC3 iterations above 0 and salts, opt-out,
  zones that are signed but have no DS at the parent, and CDS / CDNSKEY records waiting for the parent.
* Data comes from the DNS server you choose (or this computer's), asked with the DNSSEC (DO) and **checking disabled
  (CD)** flags, so a validating resolver returns data that fails validation and CertCheck can say why. CertCheck sends
  these queries with its own small DNS client (the DnsClient library can't set CD, and keeps no raw record data for
  signature checks). When the resolver strips signatures, answers SERVFAIL even with CD, or refuses the queries,
  CertCheck asks the zones' own name servers directly, starting at the root servers, and says so; when this network
  blocks DNS to the internet (many corporate networks only allow their own resolvers), it says that once instead. When
  a DNS server leaves a query unanswered over UDP (two tries) though it has answered before, it is asked once more after
  a second's pause, if the check has time left for it, since lost packets come in bursts and one lost query would leave
  the whole check inconclusive. On the Email page and Scan Website, whose other lookups use the same server, a first
  query that goes unanswered is asked again too. A SERVFAIL or REFUSED from one server is reported when the others
  don't answer.
* At most 400 queries, 24 zones and 60 seconds per check. The zone's CDS / CDNSKEY and NSEC3PARAM records are asked for
  last; when they don't fit, they are left out and the status stands.
* **Check each name server** (DNSSEC page, on by default): every address (up to 16) of every name server of the zone that
  holds the name, as delegated by the parent and as listed by the zone, is asked directly over UDP and TCP. A resolver
  only ever asks one of them, so problems of a single server stay hidden otherwise. Reported: servers that don't answer
  (IPv6 failures while IPv4 works are put down to this network), lame servers (REFUSED or not authoritative, error),
  servers of a signed zone that serve no signatures, signatures that don't validate (e.g. an out-of-date secondary) or
  no key the DS points to (errors), no TCP, different DNSKEY sets (warnings), parent/child NS mismatches (warning),
  different SOA serials (info, with the SOA refresh time as the limit), and no IPv6 name server (info).
* Other pages: DNS Lookup validates each answer when **DNSSEC** is ticked (with recursion on); the Email page has a
  DNSSEC card for the domain's MX records; Scan Website shows a DNSSEC line for the host name (validation fails = error).

**DANE** (Email page; RFC 7672)
* For each MX host, CertCheck validates the `_25._tcp.<host>` TLSA records and the host's addresses (through its CNAMEs,
  for an MX host that is an alias) with DNSSEC. Every sender that supports DANE uses it for a host when the domain's MX
  records, the host's addresses and its TLSA records are all DNSSEC-secure. TLSA records are reported as ignored
  (warning) when the host's addresses or the records themselves are unsigned. When only the MX records are unsigned,
  each sender decides (RFC 7672 §2.2.1; current Postfix versions use DANE by default): that is a warning to sign the
  domain, and the records aren't compared with the certificates. Addresses that fail validation (bogus) are an error: validating senders can't reach the host at all.
* For an alias (RFC 7672 §2.2): when its CNAMEs are all signed, the expanded name's TLSA records come first, then the
  alias's own, and only an unsigned answer or a signed "none" moves on to the next name (a lookup that fails doesn't);
  when the alias's own CNAME isn't signed, DANE doesn't apply; when a signed CNAME leads to unsigned addresses, DANE
  applies through the alias's own TLSA records.
* When the DNSSEC check of the MX records or the host's addresses is inconclusive, or the MX records' fails (which the
  DNSSEC card reports), DANE is reported as not checked (info) rather than ignored, unless the TLSA records settle it:
  unsigned ones are ignored (warning), and bogus ones are a failing lookup (warning). Running the check again is only
  suggested when a query got no answer.
* Each address's certificate, as presented over STARTTLS, is matched against the records: DANE-EE (3) matches the
  server's certificate or public key, whatever its name and dates; DANE-TA (2) matches a CA certificate the server
  sends, which must issue its certificate, and the certificate must be valid for the host with the TLSA records or for
  the mail domain (RFC 7672 §3.2.2). Selectors 0 and 1 and matching types 0, 1 (SHA-256) and 2 (SHA-512) are supported
  (OpenSSL); PKIX usages (0, 1) aren't used by SMTP and are reported as such. For DANE-TA only the certificates the
  server sends count, so a cross-signed root it sends matches even when this computer trusts its own copy of that root.
* Not ranked by the MTA-STS mode (senders that use DANE, such as Postfix and Exchange Online, hold the mail on these):
  a certificate that matches no record (error, with the certificate's `3 1 1` value to publish), no STARTTLS, a refused
  STARTTLS or a failed TLS handshake for a host with TLSA records (error), and a TLSA lookup that fails for a host where DANE applies (bogus, or SERVFAIL for the
  TLSA name or a zone on the way to it: error; no answer at all, or REFUSED and other errors that come from the DNS
  server rather than the zone, which may be this network: warning). Also: only
  whole-certificate records (`x 0 x`, which change with every renewal; warning), only records SMTP can't use (warning),
  and a single record (info: no record ready for the next key).
* Each mail server card shows a DANE line ("DANE: 3 1 1 · matches on 2 of 2 addresses"), each address row DANE ✔ / ✘,
  and a DANE card sums up every host (and counts the ones that weren't checked). With port 25 blocked, the lookups are
  still reported and the card says matching didn't run.

**Redirect check**
* Every request is a single HTTP/1.1 `GET` (`Connection: close`, no redirect following, no header rewriting), so the
  status line and Location header are shown exactly as the server sent them. HTTPS goes through OpenSSL over a normal
  socket, like the website scan; the certificates each server sends are analysed with the chain analyzer and checked
  against that request's host name. Missing intermediates, untrusted roots, expired certificates and name mismatches are
  reported for the request they belong to.
* Followed: 301, 302, 303, 307 and 308 with a Location header (relative locations are resolved). Up to 10 redirects.
* Reported: no redirect where one was expected (warning), 3xx without a Location (error), a Location that isn't an
  http(s) URL, temporary redirects (302/303/307, info), HTTPS → HTTP downgrades (error), loops and too many redirects
  (error), a final page that isn't HTTPS (warning) or answers 4xx/5xx (error), more than 3 redirects (info), and HSTS on
  the final page: enabled, missing or turned off with `max-age=0` (info), or not valid, so browsers ignore it (warning).
* **Connect to** (optional): an IP address or host name used instead of DNS for the requested URL's host, for every
  request to that host (http and https, ports from the URL). The Host header, SNI and certificate name check still use
  the URL's host, like `curl --resolve`. Other hosts in the chain are resolved normally.
* **Expected final URL** (optional): compared with where the chain ends (scheme, host, port, path and query; the
  fragment is ignored). Without a scheme, only host and path are compared.
* **Scan server** opens an HTTPS request's server on the Scan Website page (by IP address with the SNI name when DNS
  was bypassed, also when that connection failed) for the full certificate, revocation and protocol checks.

**Email**
* **MX**: every mail server must resolve; MX targets that are CNAMEs (RFC 2181 §10.3, warning) or IP addresses
  (error) are flagged; no MX falls back to the A record (warning); a null MX (`0 .`, RFC 7505) means the domain takes
  no mail. The first 32 MX records are checked, here and by the other checks; a finding names the rest. Microsoft 365, Google Workspace, Proofpoint, Mimecast and others are recognized from the MX hosts.
* **SPF** (RFC 7208): exactly one `v=spf1` record; every term's syntax (unknown mechanisms, bad IPv4 / IPv6 ranges,
  duplicate modifiers); `include:` and `redirect=` are followed (loops detected) and the DNS-lookup terms (include, a,
  mx, ptr, exists, redirect) are counted across the whole tree against the limit of 10, and the a, mx and exists terms
  that find nothing against the limit of 2 (error); includes without an SPF record (permerror); `+all`, an include that ends with it, or a range with prefix length 0 such as `ip4:0.0.0.0/0` (error);
  `?all` / no `all` (warning), `~all` (info); `ptr` (deprecated); terms after `all` (never used, so not counted);
  macros (their syntax; what they expand to can't be checked). When a `redirect=` can't be followed, the default result is
  unknown rather than "no `all`". A record that starts with a space is an error, since receivers ignore it. The include tree is shown with each record's lookup count.
* **DMARC** (RFC 7489): `_dmarc.<domain>`, or, when it has none, the record of its organizational domain (its
  `sp=` applies). The organizational domain is the name registered under a public suffix, found with the
  [Public Suffix List](https://publicsuffix.org/) as receivers do: `_dmarc.example.co.uk` for `mail.example.co.uk`,
  never `_dmarc.co.uk`. Exactly one record starting with `v=DMARC1`; `p=none` (warning: monitoring only), `quarantine`
  / `reject` (OK); `pct` below 100, `sp=none` under an enforced policy, invalid tags and values; no `rua=` (info).
  With an invalid `p=`, `sp=` or `np=` the policy isn't called enforced: receivers then act as if it were `p=none`, or
  ignore the record when it has no valid `rua=`. Test mode (`t=y`, RFC 9989) is a warning, as receivers that know it
  apply the policy one level lower.
  Report addresses in another organizational domain are checked for the `<domain>._report._dmarc.<destination>`
  authorization record; without it, receivers drop the reports. At most 20 such domains are looked up; a finding names
  the rest.
* **DKIM** (RFC 6376): `<selector>._domainkey.<domain>` for the selectors you enter (from the `s=` of a message's
  DKIM-Signature header), or 27 selectors common mail services use (`selector1/2` for Microsoft 365, `google`, `k1`,
  `s1/s2`…). CNAMEs (as Microsoft 365 publishes) are followed. The key in `p=` is decoded by OpenSSL to measure it:
  under 1024 bits is an error and 1024 a warning (RFC 8301); Ed25519 keys (RFC 8463) are accepted. Revoked keys (empty
  `p=`), testing mode (`t=y`), `h=` without SHA-256 (error: no signature can pass), repeated tags, wrong
  `v=` / `s=` and damaged base64 are reported. Common selectors that couldn't be looked up are reported as such, not as
  missing.
* **MTA-STS** (RFC 8461): the `_mta-sts` record and its `id=`; the policy is downloaded from
  `https://mta-sts.<domain>/.well-known/mta-sts.txt` (OpenSSL; an invalid certificate or a redirect makes senders ignore
  it), its version / mode / max_age / mx lines are checked, and every MX host must match an `mx:` pattern (error in
  enforce mode, warning in testing mode). A version or mode in the wrong case (`v=stsv1`,
  `mode: Enforce`) is a warning and counts as not enforce, since some senders ignore it. Not configured is info: it's optional.
* **TLS-RPT** (RFC 8460): `_smtp._tls` with `v=TLSRPTv1` and `rua=` (mailto: or https:).
* **Mail server TLS** (RFC 3207, RFC 8461): CertCheck connects to every IP address of every MX host on port 25 (at most
  16 addresses per host, six connections at a time), reads the greeting, sends `EHLO` and `STARTTLS` and checks the TLS
  handshake and certificate, including expiry, the chain, the host name (the MX host, not the mail domain) and
  revocation. No mail is sent. How serious a problem is depends on the domain's MTA-STS mode: in **enforce** mode, a missing
  STARTTLS, an untrusted, expired or mismatched certificate is an error (senders refuse to deliver); in testing mode,
  `none`, or without an MTA-STS policy it is a warning, and an expired certificate is always an error. A policy that
  isn't valid (an invalid `id=`, certificate, version or max_age) counts as not enforce, as senders ignore it. A server
  that sends no greeting, a refusing one, or rejects `EHLO` stops every sender if it answers all of them that way, but
  it may only be turning away this computer's IP address, so check from another network before calling it an outage. Results are shown per address (its SMTP greeting as a
  tooltip, and in the copied report) and per host; in **All findings** each finding names its mail server. Many home,
  office and cloud networks **block outbound port 25**: when no mail server accepts a connection, the page and the
  copied report say so once (the DNS checks are unaffected) instead of listing every address as unreachable, and a
  check on such a network can take up to about 10 seconds per batch of six addresses. The check can be switched off
  with **Check mail server TLS (port 25)**; the setting is not saved.
* **Submission ports** (RFC 6409, RFC 8314): with **Check submission ports (587, 465)** (on by default, not saved), every
  MX host address is also checked on port 587 with STARTTLS and on port 465 with TLS from the first byte, in parallel with
  port 25. These are the ports mail clients send through, so they still show the servers' certificates when port 25 is
  blocked on this network. MTA-STS and DANE don't apply to them; certificate problems keep their Scan Website severities
  (mail clients check certificates strictly), except a name mismatch, which is a warning (clients may use another name,
  e.g. smtp.example.com, which Scan Website can check). A port a host doesn't serve (every address refuses it, or accepts
  the connection and drops it, as front ends do) is info, once per host or once for the whole check: submission is often
  handled by other servers (e.g. smtp.office365.com). SMTP without STARTTLS on 587, a TLS handshake that fails after
  STARTTLS, and failures on only some addresses, are warnings. Each MX host card lists its rows for every port, with the port in front of each row.

**DNS lookups (all three pages)**
* Queries are built and sent by the [DnsClient](https://github.com/MichaCo/DnsClient.NET) library (UDP, with TCP when a
  response is truncated, or TCP only on request). Nothing is cached between queries. With no DNS server entered,
  CertCheck queries the servers configured on this computer (network adapters on Windows, `/etc/resolv.conf`
  elsewhere) and moves on to the next one if a server fails, like the operating system would. A server given by host
  name is resolved first; with a specific server, CertCheck reports exactly what that server answered.
* DNS Lookup reports NXDOMAIN, SERVFAIL, REFUSED and timeouts, whether the server offers recursion, and, with recursion
  turned off, whether it is authoritative (AA flag), so it can test a zone's own name servers. **Compare with system
  resolver** asks both and lists records only one of them returned (TTLs are ignored, and case only in host names), and
  the types the system resolver didn't answer.
* **Copy** on each page puts a plain-text report on the clipboard (dig-style for DNS Lookup) for tickets and e-mail.

## DNS resolution

Every connection CertCheck makes resolves host names with its own DNS client: website scans, redirect checks (unless
**Connect to** is used), MTA-STS policy downloads, AIA downloads, OCSP requests, CRL downloads, CAA lookups, DNSSEC
checks, the monthly Mozilla root list update, the weekly CCADB and Public Suffix List downloads and the check for a newer
release. The operating system's resolver and DNS cache are not used.
* With no DNS server chosen, the servers configured on this computer are queried (network adapters on Windows,
  `/etc/resolv.conf` elsewhere). The configuration is read again at most every 10 seconds, so connecting a VPN or
  changing networks takes effect without a restart. If a server fails, the next one is asked.
* IP addresses are used as they are, and `localhost` / `*.localhost` mean the loopback address (RFC 6761) without a
  query.
* A name without dots (e.g. `intranet`) is tried with this computer's DNS search suffixes first (each adapter's DNS
  suffix or the resolv.conf search list, then the computer's primary DNS domain), then as it is, like Windows does.
* IPv4 addresses are tried before IPv6; when an address doesn't accept the connection within 5 seconds (10 seconds
  for website scans, redirect checks, MTA-STS policy downloads and mail server checks), the next one is tried.
* Behind a proxy, only the proxy's name is resolved by CertCheck; the proxy resolves the destination.
* **Not used:** the `hosts` file. A name that only exists there won't resolve; use **Connect to** (Redirect Check) or
  scan the IP address with an SNI name (Scan Website) instead.
* **Still resolved by Windows:** the Windows root lookup described under *Root handling* (the Windows chain engine
  downloads roots itself), and proxy auto-detection (WPAD / PAC) when the system proxy is set to detect automatically.

## PFX output

| Encryption | Use for |
|---|---|
| **Modern (AES-256)** — PBES2/PBKDF2 + AES-256-CBC, HMAC-SHA256 MAC, 100,000 iterations | Windows 10 1709+ / Server 2019+, current OpenSSL, Java 11+ |
| **Compatible (3DES)** — pbeWithSHAAnd3-KeyTripleDES-CBC, HMAC-SHA1 MAC, 2,048 iterations | Windows Server 2016 and older, older appliances |

The PFX contains the private key, the certificate and the intermediates in order (root optional), with a friendly
name. Every PFX is read back with OpenSSL after it is written to confirm the key matches and the chain is complete.
Optionally the PEM files used by Apache / nginx / load balancers are written alongside.

## File naming

Everything CertCheck writes follows one convention, so a site's key, CSR and PFX are easy to match up. Files are
written directly into the folder you choose; CertCheck never creates subfolders:

```
<output folder>\
  www.example.com_2026-11-17_093015.key            private key (PKCS#8 PEM, optionally AES-256 encrypted)
  www.example.com_2026-11-17_093015.csr            certificate signing request
  www.example.com_2026-11-17_093015.cnf            equivalent OpenSSL config (re-create / audit with openssl req)
  www.example.com_2026-11-17_093015.txt            human-readable summary and next steps
  www.example.com_2026-11-20_141502.pfx            PFX built when the certificate arrives
  www.example.com_2026-11-20_141502.crt            ┐
  www.example.com_2026-11-20_141502.chain.pem      │ optional PEM files
  www.example.com_2026-11-20_141502.fullchain.pem  ┘
```

Wildcards become `wildcard.` (`*.example.com` → `wildcard.example.com`). A name that starts with a device name
Windows reserves (`CON`, `PRN`, `AUX`, `NUL`, `COM0`–`COM9`, `LPT0`–`LPT9`, e.g. `com5.example.com`) gets an underscore
prefix (`_com5.example.com_…`). Files are never overwritten (a `-2` suffix is added). On Linux/macOS key and PFX
files are created with `0600` permissions. The default output folder is `Documents\CertCheck`; the last used folder
and organization fields are remembered in the portable `CertCheck.settings.json` (see Quick start).

## Project layout

```
src/CertCheck.Core     OpenSSL bindings and all certificate logic (no UI)
  Interop/             P/Invoke (LibraryImport) for libcrypto/libssl, versioned library resolver, safe handles
  Certificates/        PEM parsing, X509 / private key wrappers, PKCS#7 bundles
  Analysis/            Chain analyzer, trust store (OS roots, Windows root lookup, Mozilla root list and its updater),
                       input parsing, AIA intermediate fetcher
  Revocation/          OCSP and CRL validation (OpenSSL) and the HTTP transport for them
  Tls/                 TLS scanner (OpenSSL over memory BIOs)
  Http/                HTTP/1.1 probe (plain or OpenSSL TLS) and the redirect checker
  Dns/                 DNS resolver (DnsClient), server parsing, the DNS Lookup tool, DNSSEC validation, the Public
                       Suffix List and its updater
  Email/               MX, SPF, DMARC, DKIM, MTA-STS and TLS-RPT checks, and the mail server TLS check
  Generation/          Key + CSR generator, file naming convention
  Pfx/                 PKCS#12 builder / reader, exporter
src/CertCheck.App      Avalonia 12 desktop app (MVVM with CommunityToolkit.Mvvm)
tests/CertCheck.Core.Tests   Unit + integration tests for the core (includes local OpenSSL TLS, HTTP(S) and DNS test servers)
tests/CertCheck.App.Tests    View-model tests and headless UI rendering tests
scripts/publish-win.ps1      Self-contained Windows build (local .NET SDK)
scripts/publish-docker.*     Release archives for Windows, macOS and Linux, built in Docker
Dockerfile, docker/          The Docker build behind publish-docker and the release workflow
.github/workflows/ci.yml       Runs the tests for every push to main and every pull request
.github/workflows/release.yml  Builds, tests and attaches the archives when a GitHub release is published
docs/install/                Install guides: windows.md, macos.md, linux.md
```

Only OpenSSL performs cryptography. .NET is used for things that are not cryptography: reading the operating
system's trusted root list (`X509Store`), asking the Windows chain engine (`X509Chain`) which root it anchors a
certificate to, so Windows downloads roots it hasn't stored yet (only the root is used; OpenSSL verifies it and
the chain), walking the PKCS#7 container structure (`System.Formats.Asn1`; each
certificate inside is then parsed by OpenSSL), HTTP transfers (AIA certificates, OCSP requests, CRLs and curl's CA
bundle), and sockets. DNS queries use the DnsClient library (Apache 2.0, no dependencies).

## Tests

```powershell
dotnet test
```

* **Core (1317 tests)**: PEM parsing, certificate and key details, key matching, chain analysis (correct, shuffled,
  missing, wrong-version intermediate, unrelated, duplicate, expired, expiring, not-yet-valid, non-CA issuer,
  private root, cross-signed root, self-signed, host names), input parsing, AIA fetching (DER, PEM, PKCS#7),
  PFX building in both profiles, CSR generation and file naming, revocation (OCSP good / revoked / unknown, delegated
  and unauthorized responders, stale and mismatched responses, CRL and delta CRL including certificate hold, bad
  signatures, LDAP addresses, the real HTTP transport), and live TLS scans against a local OpenSSL test server
  configured with correct, missing, reordered and legacy-only chains and with valid, revoked or expired OCSP staples.
  Test certificates are created with .NET's own crypto, so OpenSSL's results are cross-checked by an independent
  implementation (e.g. PFX files are opened with the OS PKCS#12 importer, CSRs with .NET's CSR parser, OCSP responses
  are encoded with .NET's ASN.1 writer and CRLs built with .NET's CRL builder).
  The DNS client is tested end to end against a local DNS server (UDP and TCP, real wire format) answering from an
  in-memory zone: records and CNAME chains, NXDOMAIN, SERVFAIL, REFUSED, timeouts, truncation and TCP fallback, flags,
  reverse lookups and comparisons. The email checks run against the same server (MX, SPF syntax, lookup counting,
  includes, loops and redirects, DMARC policies, inheritance from the organizational domain and report authorization,
  with the Public Suffix List's normal, wildcard, exception and internationalized rules and its download and refresh;
  DKIM keys generated by .NET and measured by OpenSSL, MTA-STS policies served by a local OpenSSL HTTPS server; mail
  server TLS against local SMTP servers speaking STARTTLS, with good, expired, mismatched, silent, refusing,
  EHLO-rejecting and unreachable addresses). Redirect checks use local HTTP and HTTPS servers (permanent / temporary
  redirects, connect-to, certificate problems, downgrades, loops, missing Location, too many redirects, timeouts,
  chunked bodies). Host resolution for connections is tested with names that
  only the local DNS server knows: the TLS scanner, the HTTP probe, AIA downloads and OCSP / CRL requests must all find
  them, plus localhost, search suffixes, fallback to the next address and refreshing the system DNS servers.
  CAA checks run against the local DNS server (climbing, CNAMEs, wildcards, `issue ";"`, critical tags, parameters,
  lookup failures, private CAs) with CCADB's real report format (quoted fields, odd separators, repeated keys, HTML
  instead of CSV) and its download and refresh.
  DNSSEC is tested against outside data first: the key, DS and signature examples of RFC 4034, 5702, 6605 and 8080, the
  NSEC3 hashes of RFC 5155, and the signed example zones and responses of RFC 4035 (NSEC) and RFC 5155 (NSEC3),
  extracted as test vectors. The validator then runs against test zones signed with .NET's own cryptography (secure,
  unsigned, every kind of failure, wildcards, opt-out, CNAMEs across zones, stripped signatures), over UDP and TCP, and
  through a walk from test root servers with referrals and glue. Name server checks run against one test server per name
  server, with one of them serving a stale copy, other keys, no signatures, REFUSED, no TCP or nothing at all. DANE is
  tested with every usage, selector and matching type against certificates whose hashes .NET computes, TLSA records in
  signed, unsigned and broken test zones, an alias MX host, and end to end with a local SMTP server presenting a
  matching or a different certificate, no STARTTLS, or nothing on the port. The submission ports run against local
  STARTTLS and TLS servers (expired or mismatched certificates, no STARTTLS, a port closed on every server or on one, a
  listener that accepts and drops connections), with port 25 open or blocked.
* **App (223 tests)**: view models (verify, fetch, revocation, export, scan with CAA and DNSSEC, scan list, generate, redirect, email,
  DNS lookup, DNSSEC, shared recent DNS servers, settings) and headless rendering of
  every page in light and dark themes, failing on any binding error. Set `CERTCHECK_SCREENSHOTS=<folder>` to save
  PNG screenshots of each page.

`.github/workflows/ci.yml` runs the suite on Linux and on Windows, with the OpenSSL DLLs the Windows archive bundles, for
every push to `main` and every pull request.

The suite passes on Windows with OpenSSL 4.1 and on Linux with OpenSSL 3.0 (Ubuntu 24.04) and 3.5.

## License

CertCheck is free software, licensed under the [GNU General Public License v3.0](LICENSE): you may use, change and
share it under the terms of that license. It comes with no warranty.

### Third-party components

| Component | Used for | License |
|---|---|---|
| [OpenSSL](https://www.openssl.org/) | All cryptography; its DLLs are bundled in Windows builds | Apache-2.0 |
| [Avalonia](https://avaloniaui.net/) | User interface | MIT |
| [Inter](https://rsms.me/inter/) (via Avalonia.Fonts.Inter) | User interface font | SIL Open Font License 1.1 |
| [CommunityToolkit.Mvvm](https://github.com/CommunityToolkit/dotnet) | View models | MIT |
| [DnsClient.NET](https://dnsclient.michaco.net/) | DNS queries | Apache-2.0 |
| [Public Suffix List](https://publicsuffix.org/) | DMARC organizational domains; a copy is embedded | MPL-2.0 |

Mozilla's root list (curl's CA bundle, MPL-2.0) and CCADB's list of CAA identifiers are downloaded at run time and are
not part of the source or the builds. The full license texts are in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt),
which is included in the release archives; update it when a dependency is added or changes its license.
