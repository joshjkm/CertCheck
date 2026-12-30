namespace CertCheck.Core.Certificates;

/// <summary>Immutable, display-friendly details of an X.509 certificate (extracted with OpenSSL).</summary>
public sealed record CertificateInfo
{
    /// <summary>Gets the subject DN on one line, e.g. "C = US, O = Example, CN = www.example.com".</summary>
    public required string Subject { get; init; }
    /// <summary>Gets the issuer DN on one line, in the same format as <see cref="Subject"/>.</summary>
    public required string Issuer { get; init; }
    /// <summary>Gets the subject attributes in DN order, keyed by short name, e.g. ("CN", "www.example.com").</summary>
    public required IReadOnlyList<KeyValuePair<string, string>> SubjectParts { get; init; }
    /// <summary>Gets the last (most specific) CN of the subject, or null when there is none.</summary>
    public string? CommonName { get; init; }
    /// <summary>Gets the last (most specific) CN of the issuer, or null when there is none.</summary>
    public string? IssuerCommonName { get; init; }
    /// <summary>Gets the first O of the subject, or null when there is none.</summary>
    public string? Organization { get; init; }
    /// <summary>Gets the serial number as upper-case hex.</summary>
    public required string SerialNumber { get; init; }
    /// <summary>Gets the certificate version as people write it: 3 for an X.509 v3 certificate.</summary>
    public required int Version { get; init; }
    /// <summary>Gets the start of the validity period, in UTC.</summary>
    public required DateTimeOffset NotBefore { get; init; }
    /// <summary>Gets the end of the validity period, in UTC.</summary>
    public required DateTimeOffset NotAfter { get; init; }
    /// <summary>Gets OpenSSL's long name of the signature algorithm, e.g. "sha256WithRSAEncryption".</summary>
    public required string SignatureAlgorithm { get; init; }
    /// <summary>
    /// Gets OpenSSL's short name of the digest that was signed, e.g. "SHA256", or null when the algorithm has none or it
    /// is unknown. For RSA-PSS, <see cref="SignatureAlgorithm"/> doesn't say it.
    /// </summary>
    public string? SignatureDigest { get; init; }
    /// <summary>Gets the details of the certificate's public key.</summary>
    public required KeyDetails PublicKey { get; init; }
    /// <summary>Gets the SAN entries as OpenSSL prints them, e.g. "DNS:www.example.com" or "IP:192.0.2.1".</summary>
    public required IReadOnlyList<string> SubjectAlternativeNames { get; init; }
    /// <summary>Gets the DNS names among the SAN entries, without the "DNS:" prefix.</summary>
    public required IReadOnlyList<string> DnsNames { get; init; }
    /// <summary>
    /// Gets a value indicating whether OpenSSL considers the certificate a CA certificate (e.g. Basic Constraints
    /// cA=TRUE).
    /// </summary>
    public required bool IsCertificateAuthority { get; init; }
    /// <summary>
    /// Gets a value indicating whether the certificate is self-signed: self-issued, and its own key verifies its
    /// signature. When OpenSSL can't use the signature's digest (e.g. SHA-1 where the system's crypto policy disables
    /// it), the names and key identifiers decide, so this never makes a certificate trusted.
    /// </summary>
    public required bool IsSelfSigned { get; init; }
    /// <summary>Gets a value indicating whether the subject and issuer DNs are equal.</summary>
    public required bool IsSelfIssued { get; init; }
    /// <summary>Gets the Subject Key Identifier as colon-separated hex, or null when absent.</summary>
    public string? SubjectKeyIdentifier { get; init; }
    /// <summary>
    /// Gets the key identifier of the Authority Key Identifier as colon-separated hex, or null when absent.
    /// </summary>
    public string? AuthorityKeyIdentifier { get; init; }
    /// <summary>Gets the Key Usage extension as OpenSSL prints it, or null when absent.</summary>
    public string? KeyUsage { get; init; }
    /// <summary>Gets the Extended Key Usage extension as OpenSSL prints it, or null when absent.</summary>
    public string? ExtendedKeyUsage { get; init; }
    /// <summary>Gets the Basic Constraints extension as OpenSSL prints it, or null when absent.</summary>
    public string? BasicConstraints { get; init; }
    /// <summary>
    /// Gets a value indicating whether the Basic Constraints extension says that this is a CA certificate (CA:TRUE).
    /// <see cref="IsCertificateAuthority"/> is also true for some certificates without the extension.
    /// </summary>
    public bool IsMarkedAsCa { get; init; }

    /// <summary>
    /// Gets the Basic Constraints path length limit (pathLenConstraint) of a CA certificate: the most intermediate CA
    /// certificates (not counting self-issued ones) that may come between it and the end-entity certificate. Null when
    /// there is no limit.
    /// </summary>
    public int? PathLength { get; init; }
    /// <summary>
    /// Gets a value indicating whether the certificate may be used by a TLS server: it has no Extended Key Usage, or
    /// one that includes serverAuth or anyExtendedKeyUsage.
    /// </summary>
    public required bool AllowsServerAuthentication { get; init; }
    /// <summary>Gets the "CA Issuers" URLs of the Authority Information Access extension.</summary>
    public required IReadOnlyList<string> CaIssuerUrls { get; init; }
    /// <summary>Gets the OCSP responder URLs of the Authority Information Access extension.</summary>
    public required IReadOnlyList<string> OcspUrls { get; init; }
    /// <summary>Gets the URLs of the CRL Distribution Points extension.</summary>
    public required IReadOnlyList<string> CrlUrls { get; init; }

    /// <summary>
    /// Gets the "Freshest CRL" (delta CRL) distribution points, used by e.g. Active Directory Certificate Services.
    /// </summary>
    public IReadOnlyList<string> DeltaCrlUrls { get; init; } = [];
    /// <summary>Gets the SHA-1 fingerprint of the DER certificate, as colon-separated upper-case hex.</summary>
    public required string Sha1Fingerprint { get; init; }
    /// <summary>Gets the SHA-256 fingerprint of the DER certificate, as colon-separated upper-case hex.</summary>
    public required string Sha256Fingerprint { get; init; }
    /// <summary>Gets the certificate as PEM, with LF line endings.</summary>
    public required string Pem { get; init; }

    /// <summary>Gets a short human name: CN, else O, else the full subject.</summary>
    public string DisplayName => CommonName ?? Organization ?? (string.IsNullOrEmpty(Subject) ? "(empty subject)" : Subject);

    /// <summary>Gets a short human name for the issuer: its CN, else the full issuer DN.</summary>
    public string IssuerDisplayName => IssuerCommonName ?? Issuer;

    /// <summary>Classifies the validity period relative to a point in time.</summary>
    /// <param name="now">The time to check at.</param>
    /// <param name="expiringSoonDays">
    /// The number of days before <see cref="NotAfter"/> from which a valid certificate counts as expiring soon.
    /// </param>
    /// <returns>
    /// Whether the certificate is valid, expiring soon, expired or not yet valid at <paramref name="now"/>.
    /// </returns>
    public ValidityState GetValidity(DateTimeOffset now, int expiringSoonDays = 30)
    {
        if (now < NotBefore)
        {
            return ValidityState.NotYetValid;
        }

        if (now > NotAfter)
        {
            return ValidityState.Expired;
        }

        return (NotAfter - now).TotalDays <= expiringSoonDays ? ValidityState.ExpiringSoon : ValidityState.Valid;
    }

    /// <summary>Returns the whole days left until <see cref="NotAfter"/>, rounded down.</summary>
    /// <param name="now">The time to count from.</param>
    /// <returns>The number of days; negative once the certificate has expired.</returns>
    public int DaysRemaining(DateTimeOffset now) => (int)Math.Floor((NotAfter - now).TotalDays);
}

/// <summary>Where a point in time falls relative to a certificate's validity period.</summary>
public enum ValidityState
{
    /// <summary>Within the validity period, and not close to its end.</summary>
    Valid,
    /// <summary>Within the validity period, but close to its end.</summary>
    ExpiringSoon,
    /// <summary>After the end of the validity period.</summary>
    Expired,
    /// <summary>Before the start of the validity period.</summary>
    NotYetValid,
}

/// <summary>Public (or private) key details.</summary>
/// <param name="Algorithm">The key algorithm, e.g. "RSA", "EC" or "ED25519".</param>
/// <param name="Bits">The key size in bits.</param>
/// <param name="CurveName">The EC curve (group) name, if applicable.</param>
/// <param name="ModulusHex">The RSA modulus in upper-case hex (as printed by <c>openssl x509 -modulus</c>).</param>
/// <param name="ModulusMd5">
/// The MD5 of "Modulus=&lt;hex&gt;\n", identical to <c>openssl x509 -noout -modulus | openssl md5</c>.
/// </param>
/// <param name="PublicKeySha256">The SHA-256 of the DER SubjectPublicKeyInfo (works for every key type).</param>
public sealed record KeyDetails(
    string Algorithm,
    int Bits,
    string? CurveName,
    string? ModulusHex,
    string? ModulusMd5,
    string PublicKeySha256)
{
    /// <summary>Gets a short description, e.g. "RSA 2048-bit" or "EC P-256 (256-bit)".</summary>
    public string Description => CurveName is null ? $"{Algorithm} {Bits}-bit" : $"{Algorithm} {CurveName} ({Bits}-bit)";
}
