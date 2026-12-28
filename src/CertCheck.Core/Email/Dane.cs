using System.Globalization;
using System.Net;
using CertCheck.Core.Analysis;
using CertCheck.Core.Certificates;
using CertCheck.Core.Dns.Dnssec;
using CertCheck.Core.Interop;
using CertCheck.Core.Tls;

namespace CertCheck.Core.Email;

/// <summary>One TLSA record (RFC 6698): the certificate or key a server must present.</summary>
/// <param name="Usage">The certificate usage: 0 PKIX-TA, 1 PKIX-EE, 2 DANE-TA or 3 DANE-EE.</param>
/// <param name="Selector">The selector: 0 for the whole certificate, 1 for its SubjectPublicKeyInfo.</param>
/// <param name="MatchingType">The matching type: 0 for the data itself, 1 for SHA-256, 2 for SHA-512.</param>
/// <param name="Data">The certificate association data.</param>
public sealed record TlsaRecord(int Usage, int Selector, int MatchingType, byte[] Data)
{
    /// <summary>
    /// Gets a value indicating whether SMTP senders can use this record: SMTP uses only DANE-TA (2) and DANE-EE (3)
    /// (RFC 7672 §3.1.3), with a known selector and matching type and data of the length the matching type requires.
    /// </summary>
    public bool UsableForSmtp => Usage is 2 or 3 && Selector is 0 or 1 && MatchingType switch
    {
        0 => Data.Length > 0,
        1 => Data.Length == 32,
        2 => Data.Length == 64,
        _ => false,
    };

    /// <summary>Gets the usage, selector and matching type as written in a zone file, e.g. <c>3 1 1</c>.</summary>
    public string Parameters => string.Create(CultureInfo.InvariantCulture, $"{Usage} {Selector} {MatchingType}");

    /// <summary>Gets the record in zone-file form, e.g. <c>3 1 1 0C72AC70…</c>.</summary>
    public string Text => $"{Parameters} {Convert.ToHexString(Data)}";

    /// <summary>Gets the name of the certificate usage, e.g. <c>DANE-EE</c>, or <c>usage N</c> if unknown.</summary>
    public string UsageName => Usage switch
    {
        0 => "PKIX-TA",
        1 => "PKIX-EE",
        2 => "DANE-TA",
        3 => "DANE-EE",
        _ => $"usage {Usage}",
    };

    /// <summary>Creates a record from TLSA data read from a DNS answer.</summary>
    /// <param name="data">The parsed TLSA record data.</param>
    /// <returns>The record.</returns>
    public static TlsaRecord From(TlsaData data) => new(data.Usage, data.Selector, data.MatchingType, data.Data);
}

/// <summary>Outcome of matching TLSA records against the certificates a mail server presented.</summary>
public enum TlsaMatch
{
    /// <summary>A usable record matches the server's certificate, or a CA certificate it sent that issues it.</summary>
    Match,
    /// <summary>None of the usable records match.</summary>
    NoMatch,
    /// <summary>None of the records can be used for SMTP.</summary>
    NoUsableRecords,
}

/// <summary>Result of matching TLSA records against the certificates a mail server presented.</summary>
/// <param name="Result">The outcome.</param>
/// <param name="Matched">The record that matched, or null when none did.</param>
/// <param name="Detail">What matched, or why nothing did.</param>
public sealed record TlsaMatchResult(TlsaMatch Result, TlsaRecord? Matched, string Detail);

/// <summary>Matches TLSA records against the certificates a mail server presented (RFC 7672 §3.1).</summary>
public static class TlsaMatcher
{
    /// <summary>
    /// Matches the usable TLSA records against the certificates a mail server presented: DANE-EE records against its
    /// own certificate, then DANE-TA records against the CA certificates it sent.
    /// </summary>
    /// <param name="records">The host's TLSA records.</param>
    /// <param name="scan">The STARTTLS scan of one of the host's addresses.</param>
    /// <param name="now">The time at which DANE-TA checks the certificates' dates (default: now).</param>
    /// <param name="names">The names DANE-TA accepts in the server's certificate, any of which will do (RFC 7672 §3.2.2):
    /// the host the TLSA records belong to and the mail domain (default: the name the server was scanned as).</param>
    /// <returns>The record that matched, or why none did (with the server key's <c>3 1 1</c> value).</returns>
    public static TlsaMatchResult Match(IReadOnlyList<TlsaRecord> records, TlsScanResult scan, DateTimeOffset? now = null, IReadOnlyList<string>? names = null)
    {
        var usable = records.Where(r => r.UsableForSmtp).ToList();
        if (usable.Count == 0)
        {
            return new TlsaMatchResult(TlsaMatch.NoUsableRecords, null, "none of the TLSA records can be used for SMTP");
        }

        var served = scan.ServedCertificates;
        if (served.Count == 0)
        {
            return new TlsaMatchResult(TlsaMatch.NoMatch, null, "the server presented no certificate");
        }

        // DANE-EE: the server's own certificate or key; its name and dates do not matter (RFC 7672 §3.1.1).
        foreach (var record in usable.Where(r => r.Usage == 3))
        {
            if (Matches(record, served[0]))
            {
                return new TlsaMatchResult(TlsaMatch.Match, record, $"the server's certificate matches TLSA {record.Parameters} (DANE-EE)");
            }
        }

        // DANE-TA: a CA certificate the server sends, which must issue the server's certificate, and one of the names
        // must match (RFC 7672 §3.1.2 and §3.2.2).
        var accepted = names ?? (scan.ServerName is { } scannedAs ? [scannedAs] : []);
        var nameMatches = MatchesAnyName(served[0], accepted);
        string? taProblem = null;
        foreach (var record in usable.Where(r => r.Usage == 2))
        {
            foreach (var certificate in served.Skip(1).Where(c => c.Sha256Fingerprint != served[0].Sha256Fingerprint && Matches(record, c)))
            {
                // Not looked up in scan.Analysis.Chain, which ends at this computer's own copy of a root even when the
                // server sends a cross-signed one.
                var (error, unrelated) = PathError(served, certificate, now ?? DateTimeOffset.UtcNow);
                if (unrelated)
                {
                    taProblem = $"TLSA {record.Parameters} matches {certificate.DisplayName}, which the server sends but which doesn't issue its certificate";
                    continue;
                }

                if (!nameMatches)
                {
                    taProblem = $"TLSA {record.Parameters} matches the CA {certificate.DisplayName}, but the server's certificate isn't valid for {string.Join(" or ", accepted)} (DANE-TA checks the name)";
                    continue;
                }

                if (error is not null)
                {
                    taProblem = $"TLSA {record.Parameters} matches the CA {certificate.DisplayName}, but the certificates up to it don't validate: {error} " +
                                "(DANE-TA checks their dates and CA constraints; only DANE-EE ignores them)";
                    continue;
                }

                return new TlsaMatchResult(TlsaMatch.Match, record, $"the CA certificate {certificate.DisplayName} matches TLSA {record.Parameters} (DANE-TA)");
            }
        }

        var leafKey = Convert.ToHexString(Digest(Data(served[0], 1), 1));
        return new TlsaMatchResult(TlsaMatch.NoMatch, null, (taProblem is null ? string.Empty : taProblem + ". ") +
            $"The server's certificate matches none of the TLSA records ({string.Join(", ", usable.Select(r => r.Parameters).Distinct())}); its key as a 3 1 1 record is {leafKey}");
    }

    /// <summary>
    /// Validates the PKIX path from the server's certificate up to the DANE-TA trust anchor <paramref name="anchor"/>
    /// (RFC 6698 §2.1.1, RFC 7671 §5.2): signatures, dates, CA constraints and path lengths, with only that certificate
    /// trusted, so the certificates above it do not count. Like a sender, it uses only the certificates the server sent.
    /// </summary>
    /// <param name="served">The certificates the server sent, its own first.</param>
    /// <param name="anchor">The certificate among them that a DANE-TA record matches.</param>
    /// <param name="now">The time the certificates' dates are checked at.</param>
    /// <returns>
    /// Why the path is not valid, e.g. "certificate has expired (mail.example.com)", or null when it is; and whether that
    /// is because the certificates don't lead to the anchor at all.
    /// </returns>
    private static (string? Error, bool Unrelated) PathError(IReadOnlyList<CertificateInfo> served, CertificateInfo anchor, DateTimeOffset now)
    {
        var certificates = new List<OsslCertificate>();
        try
        {
            certificates.AddRange(served.Where((c, i) => i == 0 || c.Sha256Fingerprint != anchor.Sha256Fingerprint).Append(anchor)
                .Select(c => OsslCertificate.FromPem(c.Pem)));
            using var store = LibCrypto.X509_STORE_new();
            if (store.IsInvalid || LibCrypto.X509_STORE_add_cert(store, certificates[^1].Handle) != 1)
            {
                throw OpenSslException.FromErrorQueue("Unable to create the trust anchor store");
            }

            using var untrusted = BorrowedStack.Create();
            foreach (var intermediate in certificates.Skip(1).SkipLast(1))
            {
                untrusted.Push(intermediate.Handle);
            }

            using var ctx = LibCrypto.X509_STORE_CTX_new();
            if (ctx.IsInvalid || LibCrypto.X509_STORE_CTX_init(ctx, store, certificates[0].Handle, untrusted) != 1)
            {
                throw OpenSslException.FromErrorQueue("Unable to initialize verification");
            }

            // Verify as an OpenSSL-based sender (e.g. Postfix) does: for a TLS server certificate, with the anchor
            // trusted even when it is not a self-signed root (partial chain).
            LibCrypto.X509_STORE_CTX_set_purpose(ctx, LibCrypto.X509_PURPOSE_SSL_SERVER);
            var parameters = LibCrypto.X509_STORE_CTX_get0_param(ctx);
            _ = LibCrypto.X509_VERIFY_PARAM_set_flags(parameters, new CULong((nuint)LibCrypto.X509_V_FLAG_PARTIAL_CHAIN));
            LibCrypto.X509_VERIFY_PARAM_set_time(parameters, now.ToUnixTimeSeconds());
            if (LibCrypto.X509_verify_cert(ctx) == 1)
            {
                return (null, false);
            }

            var code = LibCrypto.X509_STORE_CTX_get_error(ctx);
            var error = MemoryBio.PtrToString(LibCrypto.X509_verify_cert_error_string(new CLong(code))) ?? "verification failed";
            if (LibCrypto.X509_STORE_CTX_get_current_cert(ctx) is var current and not 0)
            {
                using var failed = OsslCertificate.FromBorrowed(current);
                error = $"{error} ({failed.Info.DisplayName})";
            }

            // X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT, DEPTH_ZERO_SELF_SIGNED_CERT, SELF_SIGNED_CERT_IN_CHAIN,
            // UNABLE_TO_GET_ISSUER_CERT_LOCALLY and UNABLE_TO_VERIFY_LEAF_SIGNATURE: the path ends before the anchor.
            return (error, code is 2 or 18 or 19 or 20 or 21);
        }
        catch (Exception ex) when (ex is OpenSslException or FormatException)
        {
            return (ex.Message, false);
        }
        finally
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }

            LibCrypto.ERR_clear_error();
        }
    }

    /// <summary>Returns a certificate's <c>3 1 1</c> value: the SHA-256 hash of its SubjectPublicKeyInfo.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <returns>The hash as upper-case hex.</returns>
    public static string KeyHash(CertificateInfo certificate) => Convert.ToHexString(Digest(Data(certificate, 1), 1));

    /// <summary>
    /// Returns whether a certificate matches a record: the part the selector names, hashed as the matching type says,
    /// equals the record's data. A certificate OpenSSL cannot read does not match.
    /// </summary>
    private static bool Matches(TlsaRecord record, CertificateInfo certificate)
    {
        try
        {
            return Digest(Data(certificate, record.Selector), record.MatchingType).AsSpan().SequenceEqual(record.Data);
        }
        catch (OpenSslException)
        {
            return false;
        }
    }

    /// <summary>
    /// Returns whether a certificate is valid for one of the names; not when OpenSSL cannot read the certificate.
    /// </summary>
    private static bool MatchesAnyName(CertificateInfo certificate, IReadOnlyList<string> names)
    {
        try
        {
            using var ossl = OsslCertificate.FromPem(certificate.Pem);
            return names.Any(ossl.MatchesHost);
        }
        catch (OpenSslException)
        {
            return false;
        }
    }

    /// <summary>Returns the DER a selector names: the whole certificate (0) or its SubjectPublicKeyInfo (1).</summary>
    private static byte[] Data(CertificateInfo certificate, int selector)
    {
        using var ossl = OsslCertificate.FromPem(certificate.Pem);
        return selector == 0 ? ossl.ToDer() : ossl.SubjectPublicKeyInfoDer();
    }

    /// <summary>Hashes data as a matching type says: SHA-256 (1), SHA-512 (2), or not at all (0).</summary>
    private static byte[] Digest(byte[] data, int matchingType) => matchingType switch
    {
        1 => OsslNative.Digest(data, LibCrypto.EVP_sha256()),
        2 => OsslNative.Digest(data, LibCrypto.EVP_sha512()),
        _ => data,
    };
}

/// <summary>DANE for one MX host: its TLSA records and whether senders use them.</summary>
/// <param name="Host">The MX host name.</param>
/// <param name="TlsaName">The TLSA name used, e.g. <c>_25._tcp.mail.example.com</c>.</param>
/// <param name="Status">The DNSSEC status of the TLSA lookup.</param>
/// <param name="Records">The TLSA records found (malformed ones left out).</param>
/// <param name="Applies">True when every sender that supports DANE uses these records: the MX records, the host's addresses
/// and the TLSA records are all DNSSEC-secure.</param>
/// <param name="LookupFailed">True when the TLSA lookup fails (bogus, or SERVFAIL); when DANE applies to the host,
/// senders that use DANE hold the mail.</param>
/// <param name="Findings">The findings about the host's DANE setup.</param>
public sealed record MailDane(string Host, string TlsaName, DnssecStatus Status, IReadOnlyList<TlsaRecord> Records, bool Applies, bool LookupFailed,
    IReadOnlyList<Finding> Findings)
{
    /// <summary>What comes before the host in the name of its TLSA records for mail (port 25, TCP).</summary>
    internal const string TlsaPrefix = "_25._tcp.";
    /// <summary>The <see cref="NotCheckedReason"/> when a DNSSEC check the outcome rests on is inconclusive.</summary>
    public const string Inconclusive = "DNSSEC inconclusive";
    /// <summary>The <see cref="NotCheckedReason"/> when the domain's MX records fail DNSSEC validation.</summary>
    public const string MxBogus = "MX records fail DNSSEC";
    /// <summary>The <see cref="NotCheckedReason"/> when the host's addresses fail DNSSEC validation.</summary>
    public const string AddressesBogus = "addresses fail DNSSEC";
    /// <summary>The <see cref="NotCheckedReason"/> when the MX host's name has no valid TLSA name.</summary>
    public const string InvalidName = "invalid host name";

    /// <summary>
    /// Gets why it could not be determined whether senders use DANE for this host, or null when it could:
    /// <see cref="Inconclusive"/> (the DNSSEC check of the MX records, the host's addresses or the TLSA records),
    /// <see cref="MxBogus"/>, <see cref="AddressesBogus"/> or <see cref="InvalidName"/>.
    /// </summary>
    public string? NotCheckedReason { get; init; }

    /// <summary>
    /// Gets a value indicating whether it is up to each sender to use the host's TLSA records, because the domain's MX
    /// records aren't DNSSEC-signed (RFC 7672 §2.2.1).
    /// </summary>
    public bool SenderDecides { get; init; }

    /// <summary>Gets the host the TLSA records belong to: the MX host, or the name it is an alias for.</summary>
    public string TlsaHost => TlsaName.StartsWith(TlsaPrefix, StringComparison.Ordinal) ? TlsaName[TlsaPrefix.Length..] : Host;

    /// <summary>Gets a value indicating whether DANE was left unchecked (see <see cref="NotCheckedReason"/>).</summary>
    public bool NotChecked => NotCheckedReason is not null;

    /// <summary>Gets a one-line status, e.g. <c>DANE: 3 1 1, 2 1 1</c> or <c>DANE: not in use</c>.</summary>
    public string Summary => LookupFailed ? "DANE: TLSA lookup fails"
        : NotChecked ? Records.Count > 0 ? $"DANE: TLSA published, not checked ({NotCheckedReason})" : $"DANE: not checked ({NotCheckedReason})"
        : Records.Count == 0 ? "DANE: not in use"
        : Applies ? $"DANE: {RecordsText}"
        : SenderDecides ? "DANE: TLSA published, used by some senders only (MX records not signed)"
        : $"DANE: TLSA published but not used ({DnssecReport.StatusText(Status).ToLowerInvariant()})";

    /// <summary>Gets the records' parameters, with repeated ones counted, e.g. <c>3 1 1 ×6, 2 1 1</c>.</summary>
    public string RecordsText => string.Join(", ", Records.GroupBy(r => r.Parameters)
        .Select(g => g.Count() == 1 ? g.Key : $"{g.Key} ×{g.Count().ToString(CultureInfo.InvariantCulture)}"));
}

/// <summary>
/// Looks up the TLSA records of each MX host (RFC 7672) and decides whether senders use them: only when the domain's MX
/// records, the host's addresses and the TLSA records are all DNSSEC-secure.
/// </summary>
/// <param name="validator">Validates the address and TLSA lookups with DNSSEC.</param>
public sealed class DaneAnalyzer(DnssecValidator validator)
{
    /// <summary>Checks DANE for each distinct MX host name, skipping IP addresses and empty names.</summary>
    /// <param name="servers">The mail servers from the MX check.</param>
    /// <param name="mxDnssec">The DNSSEC validation of the domain's MX records.</param>
    /// <param name="now">The time at which DNSSEC signatures are checked, or null for the current time.</param>
    /// <param name="cancellationToken">Cancels the lookups.</param>
    /// <returns>One result per host, in the order of <paramref name="servers"/>.</returns>
    public async Task<IReadOnlyList<MailDane>> AnalyzeAsync(IReadOnlyList<MailServer> servers, DnssecResult mxDnssec, DateTimeOffset? now,
        CancellationToken cancellationToken)
    {
        var hosts = servers.Where(s => !IPAddress.TryParse(s.Host, out _) && s.Host.Length > 0).DistinctBy(s => s.Host, StringComparer.OrdinalIgnoreCase).ToList();
        var results = await Task.WhenAll(hosts.Select(h => HostAsync(h, mxDnssec, now, cancellationToken))).ConfigureAwait(false);
        return results;
    }

    /// <summary>Returns whether a DNSSEC status leaves the answer undecided: bogus or indeterminate.</summary>
    private static bool Unknown(DnssecStatus status) => status is DnssecStatus.Bogus or DnssecStatus.Indeterminate;

    /// <summary>
    /// Checks DANE for one MX host: validates its addresses and TLSA records, decides whether senders use the records
    /// (or why that cannot be determined), and reports what senders that use DANE would run into.
    /// </summary>
    private async Task<MailDane> HostAsync(MailServer server, DnssecResult mxDnssec, DateTimeOffset? now, CancellationToken cancellationToken)
    {
        var host = server.Host;
        var alias = server.AliasOf;
        var addressName = alias is null ? host : $"{host} (an alias of {alias})";
        if (!HasTlsaName(host) || (alias is not null && !HasTlsaName(alias)))
        {
            // The names come from DNS, which can hold any bytes: one that is no host name must not end the whole check.
            return new MailDane(host, MailDane.TlsaPrefix + host, DnssecStatus.Indeterminate, [], false, false,
            [
                new Finding(Severity.Info, FindingCode.DaneNotChecked, $"DANE for {host} wasn't checked",
                    $"{addressName} contains characters that aren't allowed in a host name, or is too long to have TLSA records ({MailDane.TlsaPrefix}<mail server>). Check the MX record."),
            ]) { NotCheckedReason = MailDane.InvalidName };
        }

        // The host's A and AAAA addresses (senders connect over either; RFC 7672 §2.2.2), through its CNAME chain if it
        // is an alias, in which case the chain's own status counts (RFC 7672 §2.1.3).
        var name = DnsName.Parse(host);
        var address = Task.WhenAll(validator.ValidateAsync(name, RrType.A, now, cancellationToken), validator.ValidateAsync(name, RrType.AAAA, now, cancellationToken));
        var hostTlsa = alias is null ? Tlsa(host, now, cancellationToken) : null;
        var (addressResult, addressStatus, candidates) = Addresses(await address.ConfigureAwait(false), host, alias);

        var (tlsaName, tlsa) = hostTlsa is null
            ? await TlsaAsync(candidates, now, cancellationToken).ConfigureAwait(false)
            : (MailDane.TlsaPrefix + host, await hostTlsa.ConfigureAwait(false));
        var (records, malformed) = Records(tlsa);
        var findings = new List<Finding>();
        var mx = mxDnssec.Status;

        if (malformed > 0)
        {
            findings.Add(new Finding(Severity.Warning, FindingCode.DaneUnusableRecords,
                malformed == 1 ? $"A TLSA record of {host} is malformed" : $"{malformed} TLSA records of {host} are malformed",
                $"{tlsaName}: the record data is too short to hold the usage, selector and matching type (RFC 6698 §2.1), so senders can't use it. Fix or remove it."));
        }

        if (addressStatus == DnssecStatus.Bogus)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.DaneAddressBogus, $"The addresses of {host} fail DNSSEC validation",
                $"{DnssecReport.Sentence(addressResult.Reason)} Validating resolvers (such as 8.8.8.8, 1.1.1.1 and most ISPs' resolvers) answer SERVFAIL for {addressName}, " +
                "so senders that use them, and every sender that uses DANE, can't deliver mail to this server (RFC 7672 §2.1.2)."));
        }

        // DANE does not apply when the host's addresses or the TLSA records are proven unsigned, whatever the others are.
        // When only the MX records are, each sender may choose to use it (RFC 7672 §2.2.1), and Postfix does by default.
        if (mx == DnssecStatus.Insecure || addressStatus == DnssecStatus.Insecure || tlsa.Status == DnssecStatus.Insecure)
        {
            var senderDecides = addressStatus != DnssecStatus.Insecure && tlsa.Status != DnssecStatus.Insecure;
            if (records.Count > 0 && senderDecides)
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.DaneNotApplicable, $"Only some senders use the TLSA records for {host}",
                    $"{tlsaName} has TLSA records, but the domain's MX records aren't DNSSEC-signed. Senders may use DANE for this server anyway (RFC 7672 §2.2.1), as current Postfix versions do by default; others don't. " +
                    "Keep the records correct: a sender that uses them holds the mail when none matches. CertCheck didn't compare them with the server's certificate. Sign the domain with DNSSEC so that every sender that supports DANE uses them."));
            }
            else if (records.Count > 0)
            {
                var why = addressStatus == DnssecStatus.Insecure ? $"the addresses of {addressName} aren't DNSSEC-signed"
                    : "the TLSA records aren't DNSSEC-signed";
                findings.Add(new Finding(Severity.Warning, FindingCode.DaneNotApplicable, $"TLSA records for {host} are ignored",
                    $"{tlsaName} has TLSA records, but {why}, so senders don't use DANE for this server (RFC 7672 §2.2). Sign the zones involved, or remove the TLSA records if DANE isn't meant to be used."));
            }

            return new MailDane(host, tlsaName, tlsa.Status, records, false, false, findings) { SenderDecides = records.Count > 0 && senderDecides };
        }

        // TLSA records proven absent: DANE is not in use, whatever the rest is.
        if (tlsa.Status == DnssecStatus.Secure && records.Count == 0)
        {
            return new MailDane(host, tlsaName, tlsa.Status, records, false, false, findings);
        }

        if (addressStatus == DnssecStatus.Bogus)
        {
            // Validating senders cannot use the host at all (the error above), so whether they would use DANE for it
            // does not matter.
            return new MailDane(host, tlsaName, tlsa.Status, records, false, false, findings) { NotCheckedReason = MailDane.AddressesBogus };
        }

        // An inconclusive check of the MX records or the host's addresses (or bogus MX records) leaves open whether
        // DANE applies.
        if (Unknown(mx) || addressStatus == DnssecStatus.Indeterminate)
        {
            var (what, result) = Unknown(mx) ? ("the domain's MX records", mxDnssec) : ($"the addresses of {addressName}", addressResult);
            if (tlsa.Status == DnssecStatus.Bogus && mx != DnssecStatus.Bogus)
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.DaneLookupFailed, $"The TLSA lookup for {host} fails",
                    $"{tlsaName}: {DnssecReport.Sentence(tlsa.Reason)} Validating resolvers answer SERVFAIL for this name, so senders that use DANE for this server hold the mail. " +
                    $"Whether they do couldn't be checked, since the DNSSEC check of {what} was inconclusive: {DnssecReport.Sentence(result.Reason)}"));
                return new MailDane(host, tlsaName, tlsa.Status, records, false, true, findings);
            }

            // Running the check again only helps when a query got no answer, and the DNSSEC section is only worth
            // pointing to when the MX records are the problem, since it covers only them.
            var outcome = result.Status == DnssecStatus.Bogus ? "failed" : "was inconclusive";
            var published = records.Count > 0 ? $"{tlsaName} has TLSA records, but whether" : "Whether";
            var again = result.FailedQueryRcode == -1;
            var advice = Unknown(mx) ? again ? " See the DNSSEC section, and run the check again." : " See the DNSSEC section."
                : again ? " Run the check again." : string.Empty;
            findings.Add(new Finding(Severity.Info, FindingCode.DaneNotChecked, $"DANE for {host} wasn't checked",
                $"{published} senders use DANE for this server depends on the DNSSEC status of {what}, and that check {outcome}: {DnssecReport.Sentence(result.Reason)}{advice}"));
            return new MailDane(host, tlsaName, tlsa.Status, records, false, false, findings)
            {
                NotCheckedReason = mx == DnssecStatus.Bogus ? MailDane.MxBogus : MailDane.Inconclusive,
            };
        }

        // The MX records and the host's addresses are secure, so senders that use DANE need a validated TLSA answer.
        // They get a bogus answer, or SERVFAIL for the name or a zone on the way, too: a resolver reports a zone's
        // failure as SERVFAIL.
        if (tlsa.Status == DnssecStatus.Bogus || tlsa.FailedQueryRcode == 2)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.DaneLookupFailed, $"The TLSA lookup for {host} fails",
                $"{tlsaName}: {DnssecReport.Sentence(tlsa.Reason)} The domain and the mail server are DNSSEC-signed, so senders that use DANE (such as Postfix and Exchange Online) must get a validated answer for this name, with or without TLSA records; when the lookup fails they hold the mail. " +
                "Make sure the zone's name servers answer TLSA queries (some old or misconfigured servers fail on them) and that the answer is signed."));
            return new MailDane(host, tlsaName, tlsa.Status, records, false, true, findings);
        }

        if (tlsa.Status == DnssecStatus.Indeterminate)
        {
            var advice = tlsa.FailedQueryRcode switch
            {
                -1 => "Run the check again; if it keeps failing, make sure the zone's name servers answer TLSA queries.",
                { } rcode => $"A resolver reports a zone's failure as SERVFAIL; {WireResponse.RcodeText(rcode)} comes from the DNS server itself (or a firewall in between), " +
                             "so this is probably this network rather than the zone. Run the check with another DNS server (e.g. 1.1.1.1 or 8.8.8.8).",
                null => "Run the check again.",
            };
            findings.Add(new Finding(Severity.Warning, FindingCode.DaneNotChecked, $"The TLSA records of {host} couldn't be checked",
                $"{tlsaName}: {DnssecReport.Sentence(tlsa.Reason)} The domain and the mail server are DNSSEC-signed, so senders that use DANE (such as Postfix and Exchange Online) need a validated answer for this name, with or without TLSA records. {advice}"));
            return new MailDane(host, tlsaName, tlsa.Status, records, false, false, findings) { NotCheckedReason = MailDane.Inconclusive };
        }

        Hygiene(host, tlsaName, records, findings);
        return new MailDane(host, tlsaName, tlsa.Status, records, true, false, findings);
    }

    /// <summary>Returns whether a host has a valid name for TLSA records (<c>_25._tcp.&lt;host&gt;</c>).</summary>
    private static bool HasTlsaName(string host)
    {
        try
        {
            DnsName.Parse(MailDane.TlsaPrefix + host);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    /// <summary>Looks up and validates the TLSA records for port 25 of a host (<c>_25._tcp.&lt;host&gt;</c>).</summary>
    private Task<DnssecResult> Tlsa(string host, DateTimeOffset? now, CancellationToken cancellationToken) =>
        validator.ValidateAsync(DnsName.Parse(MailDane.TlsaPrefix + host), RrType.TLSA, now, cancellationToken);

    /// <summary>
    /// Picks the address lookup (A or AAAA) that decides for the host, and returns it with its status as DANE sees it
    /// (see <see cref="AddressStatus"/>) and the names whose TLSA records to look up. The worst status wins: bogus,
    /// then insecure, then inconclusive; the addresses are secure only when both lookups are (a proven absence of AAAA
    /// records is secure).
    /// </summary>
    private static (DnssecResult Result, DnssecStatus Status, string[] Candidates) Addresses(DnssecResult[] results, string host, string? alias) =>
        results.Select(r => (Result: r, Address: AddressStatus(r, host, alias)))
            .Select(r => (r.Result, r.Address.Status, r.Address.Candidates))
            .MaxBy(r => r.Status switch
            {
                DnssecStatus.Bogus => 3,
                DnssecStatus.Insecure => 2,
                DnssecStatus.Indeterminate => 1,
                _ => 0,
            });

    /// <summary>
    /// Returns the status of the host's addresses as DANE sees it, and the names whose TLSA records to look up
    /// (RFC 7672 §2.2.2). For an alias, an insecure CNAME at the host means DANE does not apply; a secure chain tries
    /// the expanded name first, then the host; a secure CNAME to addresses that are not signed still lets DANE apply,
    /// through the host's own TLSA records.
    /// </summary>
    private static (DnssecStatus Status, string[] Candidates) AddressStatus(DnssecResult result, string host, string? alias)
    {
        if (alias is null)
        {
            return (result.Status, [host]);
        }

        if (result.Status == DnssecStatus.Secure)
        {
            return (DnssecStatus.Secure, [alias, host]);
        }

        var cname = result.Answer.FirstOrDefault(a => a.Type == RrType.CNAME && a.Owner == DnsName.Parse(host));
        return result.Status == DnssecStatus.Insecure && cname?.Status == DnssecStatus.Secure ? (DnssecStatus.Secure, [host]) : (result.Status, [host]);
    }

    /// <summary>
    /// Looks up the TLSA records of each candidate name in turn. Only an insecure answer, or one that securely says
    /// there are none, moves on to the next name (RFC 7672 §2.2.3); a lookup that fails or is inconclusive decides the
    /// outcome. TLSA records that are not signed are kept over a later name's absence, so that they are reported as
    /// ignored.
    /// </summary>
    private async Task<(string Name, DnssecResult Result)> TlsaAsync(string[] candidates, DateTimeOffset? now, CancellationToken cancellationToken)
    {
        (string Name, DnssecResult Result)? chosen = null;
        foreach (var candidate in candidates)
        {
            var result = await Tlsa(candidate, now, cancellationToken).ConfigureAwait(false);
            var found = Records(result).Records.Count > 0;
            if (chosen is not { } kept || found || Unknown(result.Status) || Records(kept.Result).Records.Count == 0)
            {
                chosen = (MailDane.TlsaPrefix + candidate, result);
            }

            if (Unknown(result.Status) || (found && result.Status == DnssecStatus.Secure))
            {
                break;
            }
        }

        return chosen!.Value;
    }

    /// <summary>Reads an answer's TLSA records, counting those whose data is too short to read.</summary>
    private static (List<TlsaRecord> Records, int Malformed) Records(DnssecResult result)
    {
        var records = new List<TlsaRecord>();
        var malformed = 0;
        foreach (var record in result.Answer.Where(a => a.Type == RrType.TLSA).SelectMany(a => a.Records).Where(r => r.Type == RrType.TLSA))
        {
            try
            {
                records.Add(TlsaRecord.From(record.AsTlsa()));
            }
            catch (FormatException)
            {
                malformed++;
            }
        }

        return (records, malformed);
    }

    /// <summary>
    /// Adds findings about records that senders use: none or only some of them usable for SMTP, records that match
    /// whole certificates (and so change with every renewal), and a single record that leaves no room for a rollover.
    /// </summary>
    private static void Hygiene(string host, string tlsaName, List<TlsaRecord> records, List<Finding> findings)
    {
        var usable = records.Where(r => r.UsableForSmtp).ToList();
        if (usable.Count == 0)
        {
            findings.Add(new Finding(Severity.Warning, FindingCode.DaneUnusableRecords, $"None of {host}'s TLSA records can be used for SMTP",
                $"{tlsaName}: {string.Join(", ", records.Select(r => $"{r.Parameters} ({r.UsageName})"))}. SMTP only uses DANE-TA (2) and DANE-EE (3) with selector 0 or 1 and matching type 0, 1 or 2 (RFC 7672 §3.1.3), so senders fall back to unauthenticated TLS. Publish a 3 1 1 record for the server's key."));
            return;
        }

        var ignored = records.Count - usable.Count;
        if (ignored > 0)
        {
            findings.Add(new Finding(Severity.Info, FindingCode.DaneUnusableRecords, $"{ignored} of {host}'s TLSA records can't be used for SMTP",
                $"Records with usage 0 or 1 (PKIX-TA / PKIX-EE), or unknown selectors or matching types, are ignored by SMTP senders (RFC 7672 §3.1.3)."));
        }

        if (usable.All(r => r.Selector == 0))
        {
            findings.Add(new Finding(Severity.Warning, FindingCode.DaneFullCertificate, $"{host}'s TLSA records match whole certificates",
                $"{string.Join(", ", usable.Select(r => r.Parameters).Distinct())}: these change with every certificate renewal, so the TLSA records must be updated before each new certificate is installed, or mail from DANE senders stops. " +
                "Use 3 1 1 (the server's public key), which stays the same across renewals when the key is reused."));
        }

        if (usable.Count == 1)
        {
            findings.Add(new Finding(Severity.Info, FindingCode.DaneSingleRecord, $"{host} has a single TLSA record",
                "To change the key or CA without an outage, publish a TLSA record for the next key (or CA) alongside the current one, wait for the TTL, then switch (RFC 7671 §8)."));
        }
    }
}
