using CertCheck.Core.Analysis;
using CertCheck.Core.Tls;

namespace CertCheck.Core.Email;

/// <summary>
/// Turns the findings of a TLS scan of a mail server into findings ranked for mail: whether a problem matters depends
/// on the domain's MTA-STS mode, because only senders that enforce MTA-STS refuse to deliver. Pure functions, no I/O.
/// </summary>
/// <remarks>Scan Website keeps the scanner's own severities; the adjustments for mail live only here.</remarks>
public static class MailTlsFindings
{
    /// <summary>Problems that only matter for mail when a sender insists on verified TLS (MTA-STS enforce).</summary>
    private static readonly HashSet<FindingCode> ModeDependent =
    [
        FindingCode.HostnameMismatch, FindingCode.RootNotTrusted, FindingCode.RootNotInPublicList, FindingCode.RootDistrusted, FindingCode.CertificateDistrusted,
        FindingCode.SelfSignedLeaf, FindingCode.MissingIntermediate, FindingCode.WrongIssuerCertificate, FindingCode.OrderIncorrect,
        FindingCode.OpenSslVerifyFailed, FindingCode.KeyIdentifierMismatch, FindingCode.IssuerNotCa, FindingCode.IssuerCannotSign,
        FindingCode.PathLengthExceeded,
        FindingCode.LegacyOnly, FindingCode.NoModernProtocol, FindingCode.HandshakeIncomplete,
    ];

    /// <summary>Findings left out for mail: OCSP stapling is a web feature that mail servers do not use.</summary>
    private static readonly HashSet<FindingCode> Dropped =
        [FindingCode.OcspStapled, FindingCode.OcspNotStapled, FindingCode.OcspStapleInvalid];

    /// <summary>
    /// Re-ranks the findings of a successful scan on port 25 for the domain's MTA-STS <paramref name="mode"/>, and adds
    /// one for an outdated TLS version.
    /// </summary>
    /// <param name="scanFindings">The scanner's findings.</param>
    /// <param name="mode">The domain's MTA-STS mode.</param>
    /// <param name="negotiatedProtocol">The TLS version negotiated, e.g. <c>TLSv1.2</c>, or null when unknown.</param>
    /// <returns>The findings for mail, without OK findings.</returns>
    public static IReadOnlyList<Finding> FromScan(IEnumerable<Finding> scanFindings, MtaStsMode mode, string? negotiatedProtocol)
    {
        var result = new List<Finding>();
        var hasLegacyOnly = false;
        foreach (var finding in scanFindings)
        {
            if (finding.Severity == Severity.Ok || Dropped.Contains(finding.Code))
            {
                continue;
            }

            hasLegacyOnly |= finding.Code == FindingCode.LegacyOnly;
            result.Add(Adjust(finding, mode));
        }

        if (negotiatedProtocol is "TLSv1" or "TLSv1.1" && !hasLegacyOnly)
        {
            var severity = MailSeverity(mode);
            result.Add(new Finding(severity, FindingCode.MailTlsOldProtocol, "Server negotiated an outdated TLS version",
                $"The server negotiated {negotiatedProtocol}, which is deprecated and which many senders no longer accept. Enable TLS 1.2 or later on the mail server. "
                + ModeSentence(mode, severity == Severity.Error)));
        }

        return result;
    }

    /// <summary>
    /// Returns the findings of a successful scan on a submission port (587 or 465), for mail clients. Clients check
    /// certificates like browsers, so the scanner's own severities stand, except for the name: clients check the name
    /// they are configured with, which may not be the MX host's. Titles say the port, as the same server is also listed
    /// for port 25.
    /// </summary>
    /// <param name="scanFindings">The scanner's findings.</param>
    /// <param name="negotiatedProtocol">The TLS version negotiated, e.g. <c>TLSv1.2</c>, or null when unknown.</param>
    /// <param name="port">The port scanned.</param>
    /// <returns>The findings for mail clients, without OK findings.</returns>
    public static IReadOnlyList<Finding> ForClients(IEnumerable<Finding> scanFindings, string? negotiatedProtocol, int port)
    {
        var result = new List<Finding>();
        var hasLegacyOnly = false;
        foreach (var finding in scanFindings)
        {
            if (finding.Severity == Severity.Ok || Dropped.Contains(finding.Code))
            {
                continue;
            }

            hasLegacyOnly |= finding.Code == FindingCode.LegacyOnly;
            var adjusted = finding.Code == FindingCode.HostnameMismatch
                ? finding with
                {
                    Severity = Severity.Warning,
                    Detail = $"{finding.Detail} Mail clients check the server name they're configured with, which may not be this MX host's name. " +
                             "If clients use another name (e.g. smtp.<domain>), check that name on Scan Website instead.",
                }
                : finding;
            result.Add(adjusted with { Title = $"Port {port}: {adjusted.Title}" });
        }

        if (negotiatedProtocol is "TLSv1" or "TLSv1.1" && !hasLegacyOnly)
        {
            result.Add(new Finding(Severity.Warning, FindingCode.MailTlsOldProtocol, $"Port {port}: server negotiated an outdated TLS version",
                $"The server negotiated {negotiatedProtocol}, which current mail clients (and services such as Microsoft 365) no longer accept. Enable TLS 1.2 or later."));
        }

        return result;
    }

    /// <summary>Returns the finding for a scan on a submission port that failed after connecting.</summary>
    /// <param name="failure">Why the scan failed.</param>
    /// <param name="port">The port scanned.</param>
    /// <returns>A warning that says what mail clients run into.</returns>
    public static Finding ClientFailure(TlsScanException failure, int port)
    {
        var (code, title, explanation) = failure.Kind switch
        {
            TlsFailureKind.StartTlsNotOffered => (FindingCode.MailTlsStartTlsNotOffered, "Mail server does not offer STARTTLS",
                "Mail clients can't encrypt the connection: most refuse to log in, some send the password unencrypted. Turn on STARTTLS for this port."),
            TlsFailureKind.StartTlsRefused => (FindingCode.MailTlsStartTlsRefused, "Mail server refused STARTTLS", "Mail clients can't encrypt the connection."),
            TlsFailureKind.HandshakeFailed => (FindingCode.MailTlsHandshakeFailed, "TLS handshake with the mail server failed", "Mail clients can't connect securely on this port."),
            TlsFailureKind.NoGreeting => (FindingCode.MailTlsNoGreeting, "Mail server sent no greeting", "Mail clients that use this port can't send mail through this server."),
            TlsFailureKind.BadGreeting => (FindingCode.MailTlsBadGreeting, "Mail server sent an unexpected greeting", "Mail clients that use this port can't send mail through this server."),
            TlsFailureKind.EhloRejected => (FindingCode.MailTlsEhloRejected, "Mail server rejected EHLO",
                $"CertCheck introduces itself as {SmtpStartTls.EhloName}, a name that can't exist; some servers refuse such names but accept real clients."),
            _ => (FindingCode.MailTlsFailed, "TLS check of the mail server failed", string.Empty),
        };
        return new Finding(Severity.Warning, code, $"Port {port}: {title}", $"{failure.Message} {explanation}".TrimEnd());
    }

    /// <summary>
    /// Added to failures before TLS starts (no greeting, a rejecting greeting, EHLO rejected): they stop every sender,
    /// not only those that support MTA-STS, but servers often treat particular client addresses differently.
    /// </summary>
    private const string BeforeTlsSentence =
        "If the server answers every sender like this, no mail reaches this address at all, from any sender, not only those that support MTA-STS. " +
        "But a rejection or silence at this stage can be specific to this computer's IP address (blocklists, rate limits, slow greetings for " +
        "unknown senders), so check from another network before treating it as an outage.";

    /// <summary>
    /// Returns the finding for a scan on port 25 that failed after connecting (no greeting, STARTTLS not offered,
    /// handshake failed…). A failure to connect is not ranked by the mode; the checker reports it itself.
    /// </summary>
    /// <param name="failure">Why the scan failed.</param>
    /// <param name="mode">The domain's MTA-STS mode.</param>
    /// <returns>The finding, ranked for the mode.</returns>
    public static Finding FromFailure(TlsScanException failure, MtaStsMode mode)
    {
        var (code, title) = failure.Kind switch
        {
            TlsFailureKind.NoGreeting => (FindingCode.MailTlsNoGreeting, "Mail server sent no greeting"),
            TlsFailureKind.BadGreeting => (FindingCode.MailTlsBadGreeting, "Mail server sent an unexpected greeting"),
            TlsFailureKind.EhloRejected => (FindingCode.MailTlsEhloRejected, "Mail server rejected EHLO"),
            TlsFailureKind.StartTlsNotOffered => (FindingCode.MailTlsStartTlsNotOffered, "Mail server does not offer STARTTLS"),
            TlsFailureKind.StartTlsRefused => (FindingCode.MailTlsStartTlsRefused, "Mail server refused STARTTLS"),
            TlsFailureKind.HandshakeFailed => (FindingCode.MailTlsHandshakeFailed, "TLS handshake with the mail server failed"),
            _ => (FindingCode.MailTlsFailed, "TLS check of the mail server failed"),
        };

        var severity = MailSeverity(mode);
        var isError = severity == Severity.Error;
        var explanation = failure.Kind switch
        {
            // TLS isn't offered or doesn't work: exactly what senders that enforce MTA-STS refuse.
            TlsFailureKind.StartTlsNotOffered or TlsFailureKind.StartTlsRefused or TlsFailureKind.HandshakeFailed => ModeSentence(mode, isError),
            TlsFailureKind.NoGreeting or TlsFailureKind.BadGreeting => $"{RankSentence(mode, isError)} {BeforeTlsSentence}",
            TlsFailureKind.EhloRejected =>
                $"CertCheck introduces itself as {SmtpStartTls.EhloName}, a name that can't exist; some servers refuse such names but accept real senders. " +
                $"{RankSentence(mode, isError)} {BeforeTlsSentence}",

            // Other failures, e.g. the overall deadline: nothing is known about how other senders fare.
            _ => RankSentence(mode, isError),
        };
        return new Finding(severity, code, title, $"{failure.Message} {explanation}");
    }

    /// <summary>
    /// Merges identical findings (same code, severity, title and certificate) across the addresses of one host, in
    /// first-appearance order, and says which addresses a finding affects when the host has several. Findings about
    /// different certificates stay separate even when their titles match (two certificates issued for the same name).
    /// </summary>
    /// <param name="perAddress">Each address with its own findings.</param>
    /// <returns>The host's findings.</returns>
    public static IReadOnlyList<Finding> Merge(IReadOnlyList<(string Address, IReadOnlyList<Finding> Findings)> perAddress)
    {
        var groups = new List<(Finding First, List<string> Addresses)>();
        var index = new Dictionary<(FindingCode, Severity, string, string?), int>();
        foreach (var (address, findings) in perAddress)
        {
            foreach (var finding in findings)
            {
                var key = (finding.Code, finding.Severity, finding.Title, finding.CertificateFingerprint);
                if (!index.TryGetValue(key, out var position))
                {
                    position = groups.Count;
                    index[key] = position;
                    groups.Add((finding, []));
                }

                if (!groups[position].Addresses.Contains(address))
                {
                    groups[position].Addresses.Add(address);
                }
            }
        }

        var total = perAddress.Select(p => p.Address).Distinct().Count();
        return groups.Select(g => total <= 1
            ? g.First
            : g.First with
            {
                Detail = g.Addresses.Count == total
                    ? $"{g.First.Detail} Affects all {total} addresses."
                    : $"{g.First.Detail} Affects: {string.Join(", ", g.Addresses)}.",
            }).ToList();
    }

    /// <summary>Explains why a finding is ranked as it is for the domain's MTA-STS mode.</summary>
    /// <param name="mode">The domain's MTA-STS mode.</param>
    /// <param name="isError">True when the finding is ranked as an error (enforce mode).</param>
    /// <returns>The sentence to add to the finding's detail.</returns>
    public static string ModeSentence(MtaStsMode mode, bool isError)
    {
        if (isError)
        {
            return "This domain's MTA-STS policy is in enforce mode, so senders that support MTA-STS will refuse to deliver to this server.";
        }

        return $"Mail still arrives today because this domain isn't in MTA-STS enforce mode ({State(mode)}), but strict senders, and a switch to enforce, would break.";
    }

    /// <summary>
    /// Says only which MTA-STS mode ranked a finding, for failures where nothing more is known about other senders.
    /// </summary>
    /// <param name="mode">The domain's MTA-STS mode.</param>
    /// <param name="isError">True when the finding is ranked as an error (enforce mode).</param>
    /// <returns>The sentence to add to the finding's detail.</returns>
    public static string RankSentence(MtaStsMode mode, bool isError) => isError
        ? "Ranked as an error because this domain's MTA-STS policy is in enforce mode."
        : $"Ranked as a warning because this domain isn't in MTA-STS enforce mode ({State(mode)}).";

    /// <summary>Describes the MTA-STS mode in a finding's detail, e.g. <c>no MTA-STS record</c>.</summary>
    private static string State(MtaStsMode mode) => mode switch
    {
        MtaStsMode.NotConfigured => "no MTA-STS record",
        MtaStsMode.PolicyNotRead => "policy not read",
        MtaStsMode.Testing => "testing",
        MtaStsMode.None => "none",
        _ => "enforce",
    };

    /// <summary>Returns the severity of a mail TLS problem: an error in MTA-STS enforce mode, else a warning.</summary>
    private static Severity MailSeverity(MtaStsMode mode) => mode == MtaStsMode.Enforce ? Severity.Error : Severity.Warning;

    /// <summary>
    /// Re-ranks one finding for the MTA-STS mode when its problem only matters to senders that insist on verified TLS
    /// and it is at least a warning; other findings are returned unchanged.
    /// </summary>
    private static Finding Adjust(Finding finding, MtaStsMode mode)
    {
        if (!ModeDependent.Contains(finding.Code) || finding.Severity < Severity.Warning)
        {
            return finding;
        }

        // Every mode-dependent finding says which mode ranked it, whether or not the severity changed.
        var severity = MailSeverity(mode);
        return finding with { Severity = severity, Detail = $"{finding.Detail} {ModeSentence(mode, severity == Severity.Error)}" };
    }
}
