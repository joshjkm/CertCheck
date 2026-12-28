using System.Text.RegularExpressions;
using CertCheck.Core.Interop;

namespace CertCheck.Core.Certificates;

/// <summary>Result of testing whether one certificate issued another.</summary>
/// <param name="NameMatches">
/// Whether the issuer DN of the subject equals the subject DN of the candidate issuer.
/// </param>
/// <param name="SignatureValid">
/// Whether the candidate issuer's public key verifies the subject certificate's signature.
/// </param>
/// <param name="KeyIdentifierMatches">
/// Whether the AKID of the subject matches the issuer's SKID (or one of them is absent).
/// </param>
/// <param name="IssuerMaySignCertificates">
/// Whether the issuer's key usage permits certificate signing (or is unrestricted).
/// </param>
public sealed record IssuerCheck(bool NameMatches, bool SignatureValid, bool KeyIdentifierMatches, bool IssuerMaySignCertificates)
{
    /// <summary>
    /// Gets a value indicating whether the candidate issued the certificate: the names match and its key verifies the
    /// signature.
    /// </summary>
    public bool IsIssuer => NameMatches && SignatureValid;
}

/// <summary>An X.509 certificate backed by an OpenSSL <c>X509*</c>.</summary>
/// <remarks>Two instances are equal when their SHA-256 fingerprints are equal.</remarks>
public sealed partial class OsslCertificate : IDisposable, IEquatable<OsslCertificate>
{
    private readonly X509Handle _handle;
    private readonly Lazy<CertificateInfo> _info;

    /// <summary>Initializes a new instance that owns <paramref name="handle"/>.</summary>
    /// <param name="handle">The certificate handle.</param>
    private OsslCertificate(X509Handle handle)
    {
        _handle = handle;
        _info = new Lazy<CertificateInfo>(BuildInfo);
    }

    /// <summary>Gets the native certificate handle, owned by this instance.</summary>
    internal X509Handle Handle => _handle;

    /// <summary>Gets the display details of the certificate, extracted on first use.</summary>
    public CertificateInfo Info => _info.Value;

    /// <summary>Gets the SHA-256 fingerprint of the DER certificate, as colon-separated upper-case hex.</summary>
    public string Sha256Fingerprint => Info.Sha256Fingerprint;

    // ---- Construction ----

    /// <summary>Reads the first certificate in PEM text.</summary>
    /// <param name="pem">Text containing at least one PEM certificate block.</param>
    /// <returns>The certificate, which the caller disposes.</returns>
    /// <exception cref="FormatException">The text contains no certificate block.</exception>
    /// <exception cref="OpenSslException">The block is not a valid certificate.</exception>
    public static OsslCertificate FromPem(string pem)
    {
        OpenSsl.EnsureAvailable();
        var blocks = PemParser.Parse(pem);
        var block = blocks.FirstOrDefault(b => b.Kind == PemKind.Certificate)
                    ?? throw new FormatException("No PEM certificate block (-----BEGIN CERTIFICATE-----) was found.");
        return FromPemBlock(block);
    }

    /// <summary>Reads a certificate from a parsed PEM block, including OpenSSL's "TRUSTED CERTIFICATE" form.</summary>
    /// <param name="block">The PEM block.</param>
    /// <returns>The certificate, which the caller disposes.</returns>
    /// <exception cref="OpenSslException">The block is not a valid certificate.</exception>
    public static unsafe OsslCertificate FromPemBlock(PemBlock block)
    {
        OpenSsl.EnsureAvailable();
        if (block.Label == "TRUSTED CERTIFICATE")
        {
            // OpenSSL "trusted" PEM: an X509 followed by auxiliary trust data. Parse the X509 part.
            return FromDer(DecodeBase64Body(block.Pem));
        }

        LibCrypto.ERR_clear_error();
        using var bio = MemoryBio.FromString(block.Pem);

        // An empty passphrase, so OpenSSL never prompts on a console for a block with encryption headers.
        byte noPassphrase = 0;
        var handle = LibCrypto.PEM_read_bio_X509(bio, 0, 0, &noPassphrase);
        if (handle.IsInvalid)
        {
            throw OpenSslException.FromErrorQueue("The certificate is not valid PEM/X.509 data");
        }

        return new OsslCertificate(handle);
    }

    /// <summary>Reads a DER-encoded certificate.</summary>
    /// <param name="der">The DER bytes.</param>
    /// <returns>The certificate, which the caller disposes.</returns>
    /// <exception cref="OpenSslException">The data is not a DER certificate.</exception>
    public static unsafe OsslCertificate FromDer(ReadOnlySpan<byte> der)
    {
        OpenSsl.EnsureAvailable();
        LibCrypto.ERR_clear_error();
        fixed (byte* p = der)
        {
            var cursor = p;
            var handle = LibCrypto.d2i_X509(0, &cursor, new CLong(der.Length));
            if (handle.IsInvalid)
            {
                throw OpenSslException.FromErrorQueue("The data is not a DER encoded X.509 certificate");
            }

            return new OsslCertificate(handle);
        }
    }

    /// <summary>Loads a certificate file that may be PEM (one or many) or a single DER certificate.</summary>
    /// <param name="fileContent">The file content.</param>
    /// <returns>The certificates, which the caller disposes; empty for PEM text without certificate blocks.</returns>
    /// <exception cref="OpenSslException">A certificate is not valid.</exception>
    public static IReadOnlyList<OsslCertificate> LoadAll(ReadOnlySpan<byte> fileContent)
    {
        if (LooksLikeText(fileContent))
        {
            var text = System.Text.Encoding.UTF8.GetString(fileContent);
            var certificates = new List<OsslCertificate>();
            try
            {
                foreach (var block in PemParser.Parse(text).Where(b => b.Kind == PemKind.Certificate))
                {
                    certificates.Add(FromPemBlock(block));
                }
            }
            catch
            {
                // A later block failed: release the ones already read, since the caller never gets them.
                certificates.ForEach(c => c.Dispose());
                throw;
            }

            return certificates;
        }

        return [FromDer(fileContent)];
    }

    /// <summary>
    /// Wraps a certificate pointer borrowed from another OpenSSL object, taking a new reference so the certificate
    /// outlives that object.
    /// </summary>
    /// <param name="x509">The borrowed <c>X509*</c>.</param>
    /// <returns>The certificate, which the caller disposes.</returns>
    /// <exception cref="OpenSslException">The pointer is zero or the reference could not be taken.</exception>
    internal static OsslCertificate FromBorrowed(nint x509) => new(X509Handle.UpRef(x509));

    /// <summary>Wraps a certificate pointer whose reference the caller hands over; the new instance frees it.</summary>
    /// <param name="x509">The owned <c>X509*</c>.</param>
    /// <returns>The certificate, which the caller disposes.</returns>
    internal static OsslCertificate TakeOwnership(nint x509) => new(new X509Handle(x509, ownsHandle: true));

    // ---- Encoding ----

    /// <summary>Returns the certificate as PEM, with LF line endings.</summary>
    /// <returns>The PEM text.</returns>
    public string ToPem() => Info.Pem;

    /// <summary>Returns the DER encoding of the certificate.</summary>
    /// <returns>The DER bytes.</returns>
    /// <exception cref="OpenSslException">The certificate could not be encoded.</exception>
    public unsafe byte[] ToDer()
    {
        var length = LibCrypto.i2d_X509(_handle, null);
        if (length <= 0)
        {
            throw OpenSslException.FromErrorQueue("Unable to encode certificate");
        }

        var buffer = new byte[length];
        fixed (byte* p = buffer)
        {
            var cursor = p;
            LibCrypto.i2d_X509(_handle, &cursor);
        }

        return buffer;
    }

    /// <summary>Returns the DER SubjectPublicKeyInfo, which a TLSA record with selector 1 matches.</summary>
    /// <returns>The DER bytes.</returns>
    /// <exception cref="OpenSslException">The public key could not be decoded or encoded.</exception>
    public byte[] SubjectPublicKeyInfoDer()
    {
        using var key = LibCrypto.X509_get_pubkey(_handle);
        return key.IsInvalid ? throw OpenSslException.FromErrorQueue("Unable to encode the public key") : OsslNative.PublicKeyDer(key);
    }

    // ---- Relationships ----

    /// <summary>
    /// Determines whether this certificate's issuer DN equals the subject DN of <paramref name="candidateIssuer"/>.
    /// </summary>
    /// <param name="candidateIssuer">The possible issuer.</param>
    /// <returns>True when the names are equal.</returns>
    public bool IssuerNameEquals(OsslCertificate candidateIssuer)
    {
        var result = LibCrypto.X509_NAME_cmp(LibCrypto.X509_get_issuer_name(_handle),
            LibCrypto.X509_get_subject_name(candidateIssuer._handle)) == 0;
        GC.KeepAlive(candidateIssuer);
        GC.KeepAlive(this);
        return result;
    }

    /// <summary>Checks whether <paramref name="issuer"/> issued (signed) this certificate.</summary>
    /// <param name="issuer">The possible issuer.</param>
    /// <returns>The individual checks; <see cref="IssuerCheck.IsIssuer"/> gives the verdict.</returns>
    public IssuerCheck CheckIssuedBy(OsslCertificate issuer)
    {
        LibCrypto.ERR_clear_error();
        var nameMatches = LibCrypto.X509_NAME_cmp(LibCrypto.X509_get_issuer_name(_handle),
            LibCrypto.X509_get_subject_name(issuer._handle)) == 0;
        GC.KeepAlive(issuer);

        bool signatureValid;
        using (var issuerKey = LibCrypto.X509_get_pubkey(issuer._handle))
        {
            signatureValid = !issuerKey.IsInvalid && LibCrypto.X509_verify(_handle, issuerKey) == 1;
        }

        var akid = Info.AuthorityKeyIdentifier;
        var skid = issuer.Info.SubjectKeyIdentifier;
        var keyIdMatches = akid is null || skid is null || string.Equals(akid, skid, StringComparison.OrdinalIgnoreCase);

        var keyUsage = LibCrypto.X509_get_key_usage(issuer._handle);
        var maySign = keyUsage == LibCrypto.UINT32_MAX || (keyUsage & LibCrypto.KU_KEY_CERT_SIGN) != 0;

        LibCrypto.ERR_clear_error();
        return new IssuerCheck(nameMatches, signatureValid, keyIdMatches, maySign);
    }

    /// <summary>Determines whether the private key corresponds to this certificate's public key.</summary>
    /// <param name="key">The private key.</param>
    /// <returns>
    /// True when both the key comparison and OpenSSL's <c>X509_check_private_key</c> agree that they match.
    /// </returns>
    public bool MatchesPrivateKey(OsslPrivateKey key)
    {
        LibCrypto.ERR_clear_error();
        using var publicKey = LibCrypto.X509_get_pubkey(_handle);
        var equal = !publicKey.IsInvalid && LibCrypto.EVP_PKEY_eq(publicKey, key.Handle) == 1;
        var opensslCheck = LibCrypto.X509_check_private_key(_handle, key.Handle) == 1;
        LibCrypto.ERR_clear_error();
        return equal && opensslCheck;
    }

    /// <summary>
    /// Checks the certificate against a DNS host name or IP address using OpenSSL's RFC 6125 matching
    /// (<c>X509_check_host</c> / <c>X509_check_ip_asc</c>). An internationalized name (e.g. "münchen.de") is compared
    /// in its punycode form, as certificates carry it.
    /// </summary>
    /// <param name="host">The host name or IP address; a trailing dot and IPv6 brackets are allowed.</param>
    /// <returns>True when the certificate is valid for the name; false for an empty or invalid name.</returns>
    public bool MatchesHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        host = host.Trim().TrimEnd('.');
        var isAddress = System.Net.IPAddress.TryParse(host.Trim('[', ']'), out _);
        if (!isAddress)
        {
            try
            {
                host = HostNames.ToAscii(host);
            }
            catch (ArgumentException)
            {
                return false;
            }
        }

        LibCrypto.ERR_clear_error();
        var result = isAddress
            ? LibCrypto.X509_check_ip_asc(_handle, host.Trim('[', ']'), 0)
            : LibCrypto.X509_check_host(_handle, host, (nuint)System.Text.Encoding.UTF8.GetByteCount(host), 0, 0);
        LibCrypto.ERR_clear_error();
        return result == 1;
    }

    // ---- Info extraction ----

    /// <summary>
    /// Extracts the display details of the certificate; runs once, on first access to <see cref="Info"/>.
    /// </summary>
    private unsafe CertificateInfo BuildInfo()
    {
        LibCrypto.ERR_clear_error();
        var subjectName = LibCrypto.X509_get_subject_name(_handle);
        var issuerName = LibCrypto.X509_get_issuer_name(_handle);
        var subjectParts = OsslNative.NameParts(subjectName);
        var issuerParts = OsslNative.NameParts(issuerName);

        string serial;
        var bn = LibCrypto.ASN1_INTEGER_to_BN(LibCrypto.X509_get0_serialNumber(_handle), 0);
        try
        {
            serial = bn == 0 ? string.Empty : OsslNative.BignumToHex(bn);
        }
        finally
        {
            if (bn != 0)
            {
                LibCrypto.BN_free(bn);
            }
        }

        KeyDetails keyDetails;
        bool selfSigned;
        using (var publicKey = LibCrypto.X509_get_pubkey(_handle))
        {
            if (publicKey.IsInvalid)
            {
                LibCrypto.ERR_clear_error();
                keyDetails = new KeyDetails("Unknown", 0, null, null, null, string.Empty);
                selfSigned = false;
            }
            else
            {
                keyDetails = KeyInspector.Describe(publicKey);
                selfSigned = LibCrypto.X509_verify(_handle, publicKey) == 1 ||
                             (DigestIsUnusable(OpenSslException.DrainErrors()) && LibCrypto.X509_self_signed(_handle, 0) == 1);
            }
        }

        var selfIssued = LibCrypto.X509_NAME_cmp(subjectName, issuerName) == 0;
        selfSigned &= selfIssued;

        int digestNid;
        var digest = LibCrypto.X509_get_signature_info(_handle, &digestNid, null, null, null) == 1 && digestNid != 0
            ? MemoryBio.PtrToString(LibCrypto.OBJ_nid2sn(digestNid))
            : null;

        var san = Extension(LibCrypto.NID_subject_alt_name);
        var sanEntries = san == 0 ? [] : GeneralNames.Read(san);
        var aia = ExtensionText(LibCrypto.NID_info_access) ?? string.Empty;
        var crl = ExtensionText(LibCrypto.NID_crl_distribution_points) ?? string.Empty;
        var deltaCrl = ExtensionText(LibCrypto.NID_freshest_crl) ?? string.Empty;

        var eku = LibCrypto.X509_get_extended_key_usage(_handle);
        // anyExtendedKeyUsage permits server authentication too; UINT32_MAX means there is no EKU extension at all.
        const uint XKU_ANYEKU = 0x100;
        var serverAuth = eku == LibCrypto.UINT32_MAX || (eku & (LibCrypto.XKU_SSL_SERVER | XKU_ANYEKU)) != 0;

        var info = new CertificateInfo
        {
            Subject = OsslNative.NameToString(subjectName),
            Issuer = OsslNative.NameToString(issuerName),
            SubjectParts = subjectParts,
            CommonName = subjectParts.LastOrDefault(p => p.Key == "CN").Value,
            IssuerCommonName = issuerParts.LastOrDefault(p => p.Key == "CN").Value,
            Organization = subjectParts.FirstOrDefault(p => p.Key == "O").Value,
            SerialNumber = serial,
            Version = (int)LibCrypto.X509_get_version(_handle).Value + 1,
            NotBefore = OsslNative.Asn1TimeToDateTime(LibCrypto.X509_get0_notBefore(_handle)),
            NotAfter = OsslNative.Asn1TimeToDateTime(LibCrypto.X509_get0_notAfter(_handle)),
            SignatureAlgorithm = OsslNative.NidLongName(LibCrypto.X509_get_signature_nid(_handle)),
            SignatureDigest = digest,
            PublicKey = keyDetails,
            SubjectAlternativeNames = sanEntries,
            DnsNames = sanEntries.Where(e => e.StartsWith("DNS:", StringComparison.Ordinal)).Select(e => e[4..]).ToList(),
            IsCertificateAuthority = LibCrypto.X509_check_ca(_handle) != 0,
            IsSelfSigned = selfSigned,
            IsSelfIssued = selfIssued,
            SubjectKeyIdentifier = KeyId(LibCrypto.X509_get0_subject_key_id(_handle)),
            AuthorityKeyIdentifier = KeyId(LibCrypto.X509_get0_authority_key_id(_handle)),
            KeyUsage = ExtensionText(LibCrypto.NID_key_usage),
            ExtendedKeyUsage = ExtensionText(LibCrypto.NID_ext_key_usage),
            BasicConstraints = ExtensionText(LibCrypto.NID_basic_constraints),
            // OpenSSL's long is 64-bit on Linux and macOS: a limit beyond int's range is no limit in practice, not a
            // wrapped one.
            PathLength = LibCrypto.X509_get_pathlen(_handle).Value is var pathLength and >= 0 ? (int)Math.Min(pathLength, int.MaxValue) : null,
            AllowsServerAuthentication = serverAuth,
            CaIssuerUrls = AiaUrls(aia, "CA Issuers"),
            OcspUrls = AiaUrls(aia, "OCSP"),
            CrlUrls = UriRegex().Matches(crl).Select(m => m.Groups[1].Value).ToList(),
            DeltaCrlUrls = UriRegex().Matches(deltaCrl).Select(m => m.Groups[1].Value).ToList(),
            Sha1Fingerprint = Fingerprint(LibCrypto.EVP_sha1()),
            Sha256Fingerprint = Fingerprint(LibCrypto.EVP_sha256()),
            Pem = WritePem(),
        };

        LibCrypto.ERR_clear_error();
        return info;
    }

    /// <summary>
    /// Returns whether the errors of a failed signature check say that OpenSSL can't use the digest: it doesn't have it,
    /// or the system's crypto policy disables it for signatures (SHA-1 on Fedora and RHEL). A signature that doesn't
    /// verify gives other errors.
    /// </summary>
    private static bool DigestIsUnusable(List<string> errors) => errors.Any(e =>
        e.Contains("unknown message digest algorithm", StringComparison.OrdinalIgnoreCase) ||
        e.Contains("digital envelope routines::invalid digest", StringComparison.OrdinalIgnoreCase) ||
        e.Contains("digital envelope routines::unsupported", StringComparison.OrdinalIgnoreCase));

    /// <summary>Returns the value of an extension as OpenSSL prints it (as in <c>openssl x509 -text</c>).</summary>
    /// <param name="nid">The extension NID.</param>
    /// <returns>
    /// The printed value, or null when the certificate doesn't have the extension or it can't be printed.
    /// </returns>
    internal string? ExtensionText(int nid)
    {
        var extension = Extension(nid);
        if (extension == 0)
        {
            return null;
        }

        var text = MemoryBio.Capture(bio => LibCrypto.X509V3_EXT_print(bio, extension, new CULong(0), 0));
        return string.IsNullOrWhiteSpace(text) ? null : text.Trim();
    }

    /// <summary>Returns the first extension of a type, borrowed from the certificate; zero when it has none.</summary>
    private nint Extension(int nid)
    {
        var location = LibCrypto.X509_get_ext_by_NID(_handle, nid, -1);
        return location < 0 ? 0 : LibCrypto.X509_get_ext(_handle, location);
    }

    /// <summary>Formats a key identifier as colon-separated hex, or returns null when it is absent.</summary>
    private static string? KeyId(nint octetString)
    {
        var bytes = OsslNative.Asn1StringBytes(octetString);
        return bytes.Length == 0 ? null : OsslNative.ColonHex(bytes);
    }

    /// <summary>Computes the certificate fingerprint with a digest, as colon-separated upper-case hex.</summary>
    /// <exception cref="OpenSslException">The digest could not be computed.</exception>
    private unsafe string Fingerprint(nint md)
    {
        var buffer = stackalloc byte[64];
        uint length = 64;
        if (LibCrypto.X509_digest(_handle, md, buffer, &length) != 1)
        {
            throw OpenSslException.FromErrorQueue("Unable to compute certificate fingerprint");
        }

        return OsslNative.ColonHex(new ReadOnlySpan<byte>(buffer, (int)length));
    }

    /// <summary>Encodes the certificate as PEM, with LF line endings.</summary>
    /// <exception cref="OpenSslException">The certificate could not be written.</exception>
    private string WritePem()
    {
        using var bio = MemoryBio.Create();
        if (LibCrypto.PEM_write_bio_X509(bio, _handle) != 1)
        {
            throw OpenSslException.FromErrorQueue("Unable to write certificate PEM");
        }

        return MemoryBio.ReadAllText(bio).Replace("\r\n", "\n");
    }

    /// <summary>
    /// Returns the URIs of one access method ("CA Issuers" or "OCSP") from the printed Authority Information Access
    /// extension.
    /// </summary>
    private static List<string> AiaUrls(string aiaText, string method) =>
        aiaText.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(line => line.StartsWith(method + " - URI:", StringComparison.OrdinalIgnoreCase))
            .Select(line => line[(method.Length + " - URI:".Length)..].Trim())
            .ToList();

    /// <summary>Matches a URI entry ("URI:...") in printed extension text; group 1 is the URI.</summary>
    [GeneratedRegex(@"URI:(\S+)")]
    private static partial Regex UriRegex();

    /// <summary>Determines whether file content looks like PEM: a BEGIN marker within the first 4 KB.</summary>
    private static bool LooksLikeText(ReadOnlySpan<byte> content)
    {
        var probe = content[..Math.Min(content.Length, 4096)];
        return probe.IndexOf("-----BEGIN"u8) >= 0;
    }

    /// <summary>Decodes the base64 body of a PEM block, skipping the BEGIN/END lines and any header lines.</summary>
    private static byte[] DecodeBase64Body(string pem)
    {
        var lines = pem.Split('\n').Where(l => !l.StartsWith("-----", StringComparison.Ordinal) && !l.Contains(':'));
        return Convert.FromBase64String(string.Concat(lines));
    }

    // ---- Identity ----

    /// <summary>Determines whether <paramref name="other"/> is the same certificate, by SHA-256 fingerprint.</summary>
    /// <param name="other">The certificate to compare with, or null.</param>
    /// <returns>True when both have the same SHA-256 fingerprint.</returns>
    public bool Equals(OsslCertificate? other) => other is not null && other.Sha256Fingerprint == Sha256Fingerprint;

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is OsslCertificate other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode() => Sha256Fingerprint.GetHashCode(StringComparison.Ordinal);

    /// <summary>Returns the subject DN of the certificate.</summary>
    /// <returns>The subject DN on one line.</returns>
    public override string ToString() => Info.Subject;

    /// <summary>Frees the native certificate.</summary>
    public void Dispose() => _handle.Dispose();
}
