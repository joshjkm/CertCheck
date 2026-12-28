using System.Globalization;
using System.Text;
using CertCheck.Core.Analysis;
using CertCheck.Core.Dns;
using CertCheck.Core.Http;

namespace CertCheck.Core.Email;

/// <summary>The result of downloading an MTA-STS policy file.</summary>
/// <param name="Url">The policy URL, <c>https://mta-sts.&lt;domain&gt;/.well-known/mta-sts.txt</c>.</param>
/// <param name="StatusCode">The HTTP status, when a response was received.</param>
/// <param name="ContentType">The response's Content-Type header, when it has one.</param>
/// <param name="Body">The policy text, when the status was 200.</param>
/// <param name="Tls">The HTTPS server's certificate analysis.</param>
/// <param name="Error">Why the download failed, or null when a response was received.</param>
public sealed record MtaStsPolicyDownload(string Url, int? StatusCode, string? ContentType, string? Body, HttpTlsInfo? Tls, string? Error);

/// <summary>Downloads MTA-STS policies.</summary>
public interface IMtaStsPolicyFetcher
{
    /// <summary>Downloads the MTA-STS policy of a domain.</summary>
    /// <param name="domain">The mail domain.</param>
    /// <param name="cancellationToken">Cancels the download.</param>
    /// <returns>The download, or why it failed.</returns>
    Task<MtaStsPolicyDownload> FetchAsync(string domain, CancellationToken cancellationToken);
}

/// <summary>
/// Downloads MTA-STS policies over HTTPS with OpenSSL, which checks the certificate, and CertCheck's own DNS resolver.
/// </summary>
/// <param name="resolver">Resolves the policy server's name.</param>
/// <param name="trustStore">The root certificates the policy server's certificate is checked against.</param>
public sealed class HttpMtaStsPolicyFetcher(IDnsResolver resolver, ITrustStore trustStore) : IMtaStsPolicyFetcher
{
    /// <summary>Gets the port of the policy server: 443, except in tests.</summary>
    public int Port { get; init; } = 443;

    /// <summary>Gets the timeout for the download.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Gets the time the certificate is checked at, or null for the current time.</summary>
    public DateTimeOffset? Now { get; init; }

    /// <summary>
    /// Downloads <c>https://mta-sts.&lt;domain&gt;/.well-known/mta-sts.txt</c> (at most 64 KiB, without following
    /// redirects). A failed download is returned in <see cref="MtaStsPolicyDownload.Error"/> rather than thrown.
    /// </summary>
    /// <param name="domain">The mail domain.</param>
    /// <param name="cancellationToken">Cancels the download.</param>
    /// <returns>The download, or why it failed.</returns>
    public async Task<MtaStsPolicyDownload> FetchAsync(string domain, CancellationToken cancellationToken)
    {
        var url = new UriBuilder("https", $"mta-sts.{domain}", Port, "/.well-known/mta-sts.txt").Uri;
        var shown = Port == 443 ? $"https://mta-sts.{domain}/.well-known/mta-sts.txt" : url.ToString();
        try
        {
            var response = await new HttpProbe(resolver, trustStore).SendAsync(new HttpProbeRequest
            {
                Url = url,
                Timeout = Timeout,
                MaxBodyBytes = 64 * 1024,
                Now = Now,
            }, cancellationToken).ConfigureAwait(false);
            var body = response.StatusCode == 200 && response.Body is not null ? Encoding.UTF8.GetString(response.Body) : null;
            return new MtaStsPolicyDownload(shown, response.StatusCode, response.Header("Content-Type"), body, response.Tls, null);
        }
        catch (HttpProbeException ex)
        {
            return new MtaStsPolicyDownload(shown, null, null, null, ex.Tls, ex.Message);
        }
    }
}

/// <summary>What the domain's MTA-STS policy asks senders to do.</summary>
public enum MtaStsMode
{
    /// <summary>No MTA-STS TXT record.</summary>
    NotConfigured,

    /// <summary>
    /// A record exists but the policy could not be read: an invalid record, a lookup or download failure, an invalid
    /// certificate, policy fetching turned off, a policy that is not valid (e.g. no version, mode or max_age), or a version
    /// or mode in the wrong case, which only some senders accept.
    /// </summary>
    PolicyNotRead,

    /// <summary>Policy mode "none": MTA-STS is switched off.</summary>
    None,

    /// <summary>Policy mode "testing": senders report TLS problems but still deliver.</summary>
    Testing,

    /// <summary>Policy mode "enforce": senders refuse delivery without verified TLS.</summary>
    Enforce,
}

/// <summary>The MTA-STS card and the policy mode it found.</summary>
/// <param name="Section">The MTA-STS section of the report.</param>
/// <param name="Mode">The mode senders apply to the domain.</param>
public sealed record MtaStsResult(EmailCheckSection Section, MtaStsMode Mode);

/// <summary>
/// Checks MTA-STS (RFC 8461) and TLS reporting (RFC 8460): whether senders must use TLS to deliver mail to the domain,
/// and where they report problems.
/// </summary>
/// <param name="resolver">Resolves the MTA-STS and TLS-RPT records.</param>
/// <param name="fetcher">Downloads the policy; null skips the download, which leaves the mode
/// <see cref="MtaStsMode.PolicyNotRead"/>.</param>
public sealed class MtaStsAnalyzer(IDnsResolver resolver, IMtaStsPolicyFetcher? fetcher)
{
    /// <summary>Checks the MTA-STS record and policy, and the policy's MX patterns against the MX hosts.</summary>
    /// <param name="domain">The mail domain.</param>
    /// <param name="mailServers">The MX hosts, which the policy's <c>mx:</c> patterns must cover.</param>
    /// <param name="cancellationToken">Cancels the lookup and the download.</param>
    /// <returns>The MTA-STS section of the report and the mode senders apply.</returns>
    public async Task<MtaStsResult> AnalyzeAsync(string domain, IReadOnlyList<MailServer> mailServers, CancellationToken cancellationToken)
    {
        var section = new EmailCheckSection
        {
            Title = "MTA-STS",
            Purpose = "Requires senders to deliver mail over verified TLS",
            QueriedName = $"_mta-sts.{domain} (TXT), mta-sts.{domain} (HTTPS)",
            Summary = "Not checked",
            Findings = [],
        };

        var response = await resolver.QueryAsync($"_mta-sts.{domain}", DnsRecordType.TXT, cancellationToken).ConfigureAwait(false);
        if (EmailChecker.LookupFailure(response, "MTA-STS") is { } failure)
        {
            return new MtaStsResult(section with { Summary = "Lookup failed", Findings = [failure] }, MtaStsMode.PolicyNotRead);
        }

        var records = response.TxtStrings().Where(t => TagList.StartsWithVersion(t, "STSv1")).ToList();
        if (records.Count == 0)
        {
            return new MtaStsResult(section with
            {
                Summary = "Not configured",
                Findings =
                [
                    new Finding(Severity.Info, FindingCode.MtaStsNotConfigured, "MTA-STS is not configured (optional)",
                        "Without MTA-STS, an attacker on the network path can make sending servers fall back to unencrypted delivery. It needs a TXT record at " +
                        $"_mta-sts.{domain} and a policy file at https://mta-sts.{domain}/.well-known/mta-sts.txt."),
                ],
            }, MtaStsMode.NotConfigured);
        }

        section = section with { Records = records };
        if (records.Count > 1)
        {
            return new MtaStsResult(section with
            {
                Summary = "Invalid",
                Findings = [new Finding(Severity.Error, FindingCode.MtaStsInvalidRecord, $"{records.Count} MTA-STS records", "There must be exactly one; senders ignore MTA-STS otherwise.")],
            }, MtaStsMode.PolicyNotRead);
        }

        var findings = new List<Finding>();
        var (tags, _) = TagList.Parse(records[0]);
        var id = tags.Get("id");
        var invalidRecord = id is null || id.Length is 0 or > 32 || !id.All(char.IsAsciiLetterOrDigit);
        if (invalidRecord)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.MtaStsInvalidRecord, "MTA-STS record has no valid id=",
                "id= (1–32 letters and digits) is required; change it whenever the policy changes so senders fetch the new one."));
        }

        // The version and the mode are case-sensitive (RFC 8461 §3.1 and §3.2). Not every sender is that strict, so the
        // policy is still checked, but it can't be counted on.
        var inexact = !string.Equals(records[0].Split(';')[0].TrimEnd(), "v=STSv1", StringComparison.Ordinal);
        if (inexact)
        {
            findings.Add(new Finding(Severity.Warning, FindingCode.MtaStsInvalidRecord, "Version tag should be exactly \"v=STSv1\"",
                "The record must begin with v=STSv1, in this case and without spaces. Some senders ignore other spellings, and MTA-STS with them."));
        }

        var details = new List<ReportRow> { new("Policy id", id ?? "missing", true) };
        if (fetcher is null)
        {
            return new MtaStsResult(section with { Summary = "Record found", Details = details, Findings = findings }, MtaStsMode.PolicyNotRead);
        }

        var download = await fetcher.FetchAsync(domain, cancellationToken).ConfigureAwait(false);
        details.Add(new ReportRow("Policy URL", download.Url, true));
        var analysis = download.Tls?.Analysis;
        var invalidCertificate = analysis is { ErrorCount: > 0 };
        if (invalidCertificate)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.MtaStsPolicyUnavailable, $"mta-sts.{domain} has an invalid certificate",
                $"Senders only accept a policy served with a valid certificate, so the policy is ignored: {string.Join("; ", analysis!.Findings.Where(f => f.Severity == Severity.Error).Select(f => f.Title))}."));
        }

        if (download.Error is not null || download.StatusCode != 200 || download.Body is null)
        {
            var reason = download.Error ?? (download.StatusCode is >= 300 and < 400
                ? $"the server answered {download.StatusCode} (a redirect); senders must not follow redirects for MTA-STS"
                : $"the server answered HTTP {download.StatusCode}");
            findings.Add(new Finding(Severity.Error, FindingCode.MtaStsPolicyUnavailable, "MTA-STS policy can't be downloaded",
                $"{download.Url}: {reason}. Senders treat the domain as if MTA-STS weren't configured."));
            return new MtaStsResult(section with { Summary = "Policy unavailable", Details = details, Findings = findings }, MtaStsMode.PolicyNotRead);
        }

        if (download.ContentType is { } type && !type.StartsWith("text/plain", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new Finding(Severity.Warning, FindingCode.MtaStsPolicyInvalid, $"Policy served as {type}", "RFC 8461 requires Content-Type text/plain; some senders reject other types."));
        }

        // A byte-order mark would otherwise be read as part of the first key ("\uFEFFversion"), as if the version line
        // were missing.
        var body = download.Body;
        if (body.StartsWith('\uFEFF'))
        {
            findings.Add(new Finding(Severity.Warning, FindingCode.MtaStsPolicyInvalid, "Policy file starts with a byte-order mark",
                "The file begins with an invisible UTF-8 byte-order mark (EF BB BF) before \"version: STSv1\". Senders that read the file strictly may reject the " +
                "policy. Save it as UTF-8 without a BOM (or as plain ASCII)."));
            body = body.TrimStart('\uFEFF');
        }

        var policy = ParsePolicy(body);
        var mode = policy.Get("mode")?.ToLowerInvariant();
        var patterns = policy.Where(p => p.Key == "mx").Select(p => p.Value.ToLowerInvariant()).ToList();
        var maxAgeText = policy.Get("max_age");
        if (policy.Get("version") != "STSv1")
        {
            findings.Add(new Finding(Severity.Error, FindingCode.MtaStsPolicyInvalid, "Policy has no \"version: STSv1\" line", "The policy file must start with version: STSv1."));
        }

        if (mode is not ("enforce" or "testing" or "none"))
        {
            findings.Add(new Finding(Severity.Error, FindingCode.MtaStsPolicyInvalid, mode is null ? "Policy has no mode" : $"Invalid mode \"{mode}\"", "mode must be enforce, testing or none."));
        }
        else if (policy.Get("mode") != mode)
        {
            inexact = true;
            findings.Add(new Finding(Severity.Warning, FindingCode.MtaStsPolicyInvalid, $"Mode should be lower-case: \"{mode}\"",
                $"The policy says \"mode: {policy.Get("mode")}\". The mode is case-sensitive, so some senders ignore the policy."));
        }

        if (!long.TryParse(maxAgeText, NumberStyles.None, CultureInfo.InvariantCulture, out var maxAge) || maxAge > 31557600)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.MtaStsPolicyInvalid, "Policy has no valid max_age", "max_age (seconds, up to 31557600) is required."));
        }
        else if (maxAge < 86400 && mode == "enforce")
        {
            findings.Add(new Finding(Severity.Info, FindingCode.MtaStsPolicyInvalid, $"Short max_age ({maxAge} seconds)",
                "Senders cache the policy only this long, which weakens protection; one week (604800) or more is recommended."));
        }

        if (patterns.Count == 0 && mode != "none")
        {
            findings.Add(new Finding(Severity.Error, FindingCode.MtaStsPolicyInvalid, "Policy lists no mx: patterns", "List every MX host (or a wildcard such as *.example.com)."));
        }

        var unmatched = mailServers.Where(s => !patterns.Any(p => MatchesPattern(s.Host, p))).Select(s => s.Host).ToList();
        if (patterns.Count > 0 && unmatched.Count > 0 && mode is "enforce" or "testing")
        {
            findings.Add(new Finding(mode == "enforce" ? Severity.Error : Severity.Warning, FindingCode.MtaStsMxMismatch,
                $"MX host{(unmatched.Count == 1 ? string.Empty : "s")} not in the policy: {string.Join(", ", unmatched)}",
                mode == "enforce"
                    ? "Senders that enforce MTA-STS won't deliver to these servers. Add them to the policy's mx: lines (and change the id in DNS)."
                    : "In enforce mode, senders would refuse to deliver to these servers. Add them to the policy before switching to enforce."));
        }

        if (mode == "testing")
        {
            findings.Add(new Finding(Severity.Info, FindingCode.MtaStsTesting, "MTA-STS is in testing mode",
                "Senders report TLS problems (with TLS-RPT) but still deliver. Switch to mode: enforce when reports are clean."));
        }
        else if (mode == "none")
        {
            findings.Add(new Finding(Severity.Info, FindingCode.MtaStsTesting, "MTA-STS mode is none", "The policy is switched off (used to retire MTA-STS)."));
        }

        if (findings.All(f => f.Severity < Severity.Warning) && mode == "enforce")
        {
            findings.Insert(0, new Finding(Severity.Ok, FindingCode.MtaStsValid, "MTA-STS is enforced",
                $"Senders that support MTA-STS only deliver to {string.Join(", ", patterns)} over TLS with a valid certificate."));
        }

        details.Add(new ReportRow("Mode", mode ?? "missing"));
        details.Add(new ReportRow("MX patterns", patterns.Count == 0 ? "none" : string.Join(", ", patterns), true));
        details.Add(new ReportRow("Max age", maxAgeText is null ? "missing" : $"{maxAgeText} seconds"));
        // Senders ignore a policy behind an invalid record or an invalid certificate, and an invalid policy (no
        // version, no valid max_age…; RFC 8461 §3.2), whatever mode it declares. Some also ignore one in the wrong case.
        var invalidPolicy = findings.Any(f => f.Code == FindingCode.MtaStsPolicyInvalid && f.Severity == Severity.Error);
        var policyMode = invalidRecord || invalidCertificate || invalidPolicy || inexact ? MtaStsMode.PolicyNotRead : mode switch
        {
            "enforce" => MtaStsMode.Enforce,
            "testing" => MtaStsMode.Testing,
            "none" => MtaStsMode.None,
            _ => MtaStsMode.PolicyNotRead,
        };
        return new MtaStsResult(section with { Summary = mode is null ? "Invalid policy" : inexact ? $"{mode}, ignored by some senders" : mode, Details = details, Findings = findings }, policyMode);
    }

    /// <summary>Parses the <c>key: value</c> lines of a policy file; lines without a colon are skipped.</summary>
    /// <param name="text">The policy file.</param>
    /// <returns>The keys (lower-cased) and values, in order.</returns>
    public static List<KeyValuePair<string, string>> ParsePolicy(string text) =>
        text.Split('\n')
            .Select(l => l.TrimEnd('\r'))
            .Where(l => l.Contains(':'))
            .Select(l => new KeyValuePair<string, string>(l[..l.IndexOf(':')].Trim().ToLowerInvariant(), l[(l.IndexOf(':') + 1)..].Trim()))
            .ToList();

    /// <summary>
    /// Returns whether an MX host matches a policy's <c>mx:</c> pattern: <c>mail.example.com</c> matches itself;
    /// <c>*.example.com</c> matches exactly one more label on the left.
    /// </summary>
    /// <param name="host">The MX host name.</param>
    /// <param name="pattern">The pattern, lower-case.</param>
    /// <returns>True when the host matches.</returns>
    public static bool MatchesPattern(string host, string pattern)
    {
        var name = DnsNames.Trim(host);
        var p = DnsNames.Trim(pattern);
        if (p.StartsWith("*.", StringComparison.Ordinal))
        {
            var suffix = p[1..];
            return name.EndsWith(suffix, StringComparison.Ordinal) && !name[..^suffix.Length].Contains('.') && name.Length > suffix.Length;
        }

        return name == p;
    }

    /// <summary>Checks the domain's TLS reporting record at <c>_smtp._tls.&lt;domain&gt;</c> (RFC 8460).</summary>
    /// <param name="domain">The mail domain.</param>
    /// <param name="mtaStsConfigured">True when the domain has an MTA-STS record, which makes TLS reporting
    /// recommended.</param>
    /// <param name="cancellationToken">Cancels the lookup.</param>
    /// <returns>The TLS-RPT section of the report.</returns>
    public async Task<EmailCheckSection> AnalyzeTlsRptAsync(string domain, bool mtaStsConfigured, CancellationToken cancellationToken)
    {
        var section = new EmailCheckSection
        {
            Title = "TLS-RPT",
            Purpose = "Where senders report TLS delivery problems",
            QueriedName = $"_smtp._tls.{domain} (TXT)",
            Summary = "Not checked",
            Findings = [],
        };

        var response = await resolver.QueryAsync($"_smtp._tls.{domain}", DnsRecordType.TXT, cancellationToken).ConfigureAwait(false);
        if (EmailChecker.LookupFailure(response, "TLS-RPT") is { } failure)
        {
            return section with { Summary = "Lookup failed", Findings = [failure] };
        }

        var records = response.TxtStrings().Where(t => TagList.StartsWithVersion(t, "TLSRPTv1")).ToList();
        if (records.Count == 0)
        {
            return section with
            {
                Summary = "Not configured",
                Findings =
                [
                    new Finding(Severity.Info, FindingCode.TlsRptMissing, "TLS reporting is not configured (optional)",
                        (mtaStsConfigured ? "Recommended with MTA-STS: " : string.Empty) +
                        $"senders can e-mail daily reports about failed TLS connections to your mail servers. Publish \"v=TLSRPTv1; rua=mailto:tls-reports@{domain}\" at _smtp._tls.{domain}."),
                ],
            };
        }

        if (records.Count > 1)
        {
            return section with
            {
                Summary = "Invalid",
                Records = records,
                Findings = [new Finding(Severity.Error, FindingCode.TlsRptInvalid, $"{records.Count} TLS-RPT records", "There must be exactly one.")],
            };
        }

        var (tags, _) = TagList.Parse(records[0]);
        var rua = tags.Get("rua");
        var destinations = (rua ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        if (destinations.Count == 0 || destinations.Any(d => !d.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase) && !d.StartsWith("https:", StringComparison.OrdinalIgnoreCase)))
        {
            return section with
            {
                Summary = "Invalid",
                Records = records,
                Findings = [new Finding(Severity.Error, FindingCode.TlsRptInvalid, "TLS-RPT record needs rua= with mailto: or https: addresses", "e.g. v=TLSRPTv1; rua=mailto:tls-reports@example.com")],
            };
        }

        return section with
        {
            Summary = "Configured",
            Records = records,
            Details = [new ReportRow("Reports to", string.Join(", ", destinations), true)],
            Findings = [new Finding(Severity.Ok, FindingCode.TlsRptValid, "TLS reporting is configured", $"Reports go to {string.Join(", ", destinations)}.")],
        };
    }
}
