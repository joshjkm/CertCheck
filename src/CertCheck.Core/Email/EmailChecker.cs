using System.Globalization;
using System.Text;
using CertCheck.Core.Analysis;
using CertCheck.Core.Dns;
using CertCheck.Core.Dns.Dnssec;
using CertCheck.Core.Tls;

namespace CertCheck.Core.Email;

/// <summary>
/// Checks the DNS records that make email for a domain work and hard to spoof: MX, SPF, DMARC, DKIM, MTA-STS and
/// TLS-RPT, and optionally DNSSEC, DANE, STARTTLS and the mail servers' certificates. Every query goes through the
/// given resolver (CertCheck's own DNS client, optionally pointed at a specific server).
/// </summary>
/// <param name="resolver">Resolves every DNS query of the check.</param>
/// <param name="policyFetcher">Downloads MTA-STS policies; null skips the download.</param>
/// <param name="mailTlsScanner">Scans the MX hosts' addresses with STARTTLS (see
/// <see cref="EmailRequest.CheckMailServerTls"/>); null skips the mail server TLS check.</param>
/// <param name="dnssec">Validates the domain's MX records, and the DANE lookups, with DNSSEC (through the same DNS
/// server); null skips DNSSEC and DANE.</param>
public sealed class EmailChecker(IDnsResolver resolver, IMtaStsPolicyFetcher? policyFetcher = null, TlsScanner? mailTlsScanner = null,
    DnssecValidator? dnssec = null)
{
    /// <summary>Gets the SMTP port the mail server TLS check connects to.</summary>
    public int MailPort { get; init; } = 25;

    /// <summary>
    /// Gets the Public Suffix List that determines the Organizational Domain DMARC inherits a policy from; null for the
    /// built-in copy.
    /// </summary>
    public PublicSuffixList? PublicSuffixes { get; init; }

    /// <summary>Gets the STARTTLS submission port (see <see cref="EmailRequest.CheckSubmissionTls"/>).</summary>
    public int SubmissionPort { get; init; } = 587;

    /// <summary>Gets the submission port checked with TLS from the first byte.</summary>
    public int SubmissionsPort { get; init; } = 465;

    /// <summary>
    /// Normalizes the input to a domain name: accepts <c>user@example.com</c>, <c>https://example.com/…</c> or
    /// <c>example.com</c>.
    /// </summary>
    /// <param name="input">The domain, an e-mail address or a URL.</param>
    /// <returns>The normalized domain name.</returns>
    /// <exception cref="DnsInputException">The input is not a valid, full domain name.</exception>
    public static string ParseDomain(string? input)
    {
        var text = (input ?? string.Empty).Trim();
        if (Uri.TryCreate(text, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https" or "mailto")
        {
            text = uri.Scheme == "mailto" ? uri.OriginalString[7..] : uri.Host;
        }

        if (text.Contains('@'))
        {
            text = text[(text.LastIndexOf('@') + 1)..];
        }

        var domain = DnsNames.Normalize(text);
        return domain.Contains('.') ? domain : throw new DnsInputException($"'{text}' is not a full domain name (e.g. example.com).");
    }

    /// <summary>
    /// Runs the email checks for a domain: MX first, then SPF, DMARC, DKIM, MTA-STS and DNSSEC in parallel, then
    /// TLS-RPT, DANE and the mail server TLS checks.
    /// </summary>
    /// <param name="request">The domain and the checks to run.</param>
    /// <param name="cancellationToken">Cancels the check.</param>
    /// <returns>The report.</returns>
    /// <exception cref="DnsInputException">The domain is not a valid, full domain name.</exception>
    public async Task<EmailReport> CheckAsync(EmailRequest request, CancellationToken cancellationToken = default)
    {
        var domain = ParseDomain(request.Domain);
        var counting = new CountingResolver(resolver);

        var mx = await new MxAnalyzer(counting).AnalyzeAsync(domain, cancellationToken).ConfigureAwait(false);
        if (mx.DomainMissing)
        {
            return new EmailReport
            {
                Domain = domain,
                Server = resolver.ServerDescription,
                Sections = [],
                GeneralFindings = mx.Section.Findings,
                AnyResponse = true,
            };
        }

        var spf = new SpfAnalyzer(counting).AnalyzeAsync(domain, cancellationToken);
        var dmarc = new DmarcAnalyzer(counting, PublicSuffixes).AnalyzeAsync(domain, cancellationToken);
        var dkim = new DkimAnalyzer(counting).AnalyzeAsync(domain, request.DkimSelectors, mx.Provider, cancellationToken);
        var transport = new MtaStsAnalyzer(counting, request.FetchMtaStsPolicy ? policyFetcher : null);
        var mtaSts = transport.AnalyzeAsync(domain, mx.Servers, cancellationToken);
        var dnssecResult = dnssec?.ValidateAsync(DnsName.Parse(domain), RrType.MX, request.Now, cancellationToken) ?? Task.FromResult<DnssecResult?>(null)!;
        await Task.WhenAll(spf, dmarc, dkim, mtaSts, dnssecResult).ConfigureAwait(false);
        var tlsRpt = await transport.AnalyzeTlsRptAsync(domain, mtaSts.Result.Section.Records.Count > 0, cancellationToken).ConfigureAwait(false);
        var dane = dnssec is not null && dnssecResult.Result is { } mxDnssec
            ? await new DaneAnalyzer(dnssec).AnalyzeAsync(mx.Servers, mxDnssec, request.Now, cancellationToken).ConfigureAwait(false)
            : null;

        // The names senders that use DANE accept in a certificate: the domain, and the name that has the MX records if the
        // domain is an alias.
        var mailDomains = (dnssecResult.Result?.Answer ?? []).Where(a => a.Type == RrType.MX).Select(a => a.Owner.ToString()).Prepend(domain)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        // The MTA-STS mode ranks the mail server findings, so the mail server TLS check runs once the mode is known.
        // The submission ports are checked at the same time.
        var relay = request.CheckMailServerTls && mailTlsScanner is not null
            ? new MailTlsChecker(mailTlsScanner, MailPort).CheckAsync(mx.Servers, mtaSts.Result.Mode, request.MailTlsTimeout, request.Now, cancellationToken, dane, mailDomains)
            : Task.FromResult<MailTlsReport?>(null);
        var submission = request.CheckSubmissionTls && mailTlsScanner is not null
            ? new[] { (SubmissionPort, MailService.Submission), (SubmissionsPort, MailService.Submissions) }
                .Select(p => new MailTlsChecker(mailTlsScanner, p.Item1, p.Item2).CheckAsync(mx.Servers, mtaSts.Result.Mode, request.MailTlsTimeout, request.Now, cancellationToken))
                .ToList()
            : [];
        await Task.WhenAll(submission.Cast<Task>().Append(relay)).ConfigureAwait(false);
        var mailTls = relay.Result;

        return new EmailReport
        {
            Domain = domain,
            Server = resolver.ServerDescription,
            Sections =
            [
                mx.Section, spf.Result, dmarc.Result, dkim.Result, mtaSts.Result.Section, tlsRpt, .. DnssecSection(domain, dnssecResult.Result),
                .. DaneSection(dnssecResult.Result, dane),
            ],
            Dnssec = dnssecResult.Result,
            Dane = dane,
            MtaStsMode = mtaSts.Result.Mode,
            MailTls = mailTls,
            SubmissionTls = submission.Select(t => t.Result).OfType<MailTlsReport>().ToList(),
            AnyResponse = counting.Responses > 0,
            Now = request.Now,
        };
    }

    /// <summary>
    /// Builds the DNSSEC card: the status of the domain's MX records and its zone's keys, or nothing when DNSSEC was
    /// not checked.
    /// </summary>
    /// <param name="domain">The mail domain.</param>
    /// <param name="result">The DNSSEC validation of the MX records, or null when DNSSEC was not checked.</param>
    /// <returns>The DNSSEC section, or no section.</returns>
    internal static IEnumerable<EmailCheckSection> DnssecSection(string domain, DnssecResult? result)
    {
        if (result is null)
        {
            yield break;
        }

        var zone = result.NameZone;
        var path = result.Chain.Where(z => result.Name.IsAtOrBelow(z.Zone)).Select(z => z.Zone.IsRoot ? "." : z.Zone.ToString());
        var details = new List<ReportRow> { new("Data from", result.Source) };
        if (result.Status == DnssecStatus.Secure)
        {
            details.Insert(0, new ReportRow("Chain", string.Join(" → ", path), Mono: true));
        }

        yield return new EmailCheckSection
        {
            Title = "DNSSEC",
            Purpose = "Signs the domain's DNS records so they can't be forged (needed for DANE)",
            QueriedName = $"{domain} MX",
            Summary = DnssecReport.StatusText(result.Status),
            Records = zone is { Status: DnssecStatus.Secure or DnssecStatus.Bogus }
                ? [.. zone.Ds.Select(DnssecReport.DsText), .. zone.Keys.Select(DnssecReport.KeyText)]
                : [],
            Details = details,
            Findings = result.Findings,
        };
    }

    /// <summary>
    /// Builds the DANE card: each MX host's TLSA records and whether senders use them, or nothing when DNSSEC was not
    /// checked.
    /// </summary>
    /// <param name="mxDnssec">The DNSSEC validation of the MX records, or null when DNSSEC was not checked.</param>
    /// <param name="dane">The DANE lookups of the MX hosts, or null when DNSSEC was not checked.</param>
    /// <returns>The DANE section, or no section.</returns>
    internal static IEnumerable<EmailCheckSection> DaneSection(DnssecResult? mxDnssec, IReadOnlyList<MailDane>? dane)
    {
        if (mxDnssec is null || dane is null)
        {
            yield break;
        }

        var findings = dane.SelectMany(d => d.Findings).ToList();
        var used = dane.Count(d => d.Applies);
        var notChecked = dane.Where(d => d.NotChecked).ToList();
        var notCheckedReasons = notChecked.Select(d => d.NotCheckedReason).Distinct().ToList();
        if (dane.All(d => d.Records.Count == 0 && !d.LookupFailed && !d.NotChecked))
        {
            // An inconclusive check of the MX records does not mean they are unsigned; the DNSSEC section reports it.
            findings.Add(mxDnssec.Status != DnssecStatus.Insecure
                ? new Finding(Severity.Info, FindingCode.DaneNotInUse, "DANE isn't in use",
                    "None of the mail servers has TLSA records (_25._tcp.<mail server>). With DNSSEC in place, publishing a 3 1 1 TLSA record for each mail server's key lets senders that use DANE (such as Postfix and Exchange Online) require TLS with that key.")
                : new Finding(Severity.Info, FindingCode.DaneNotInUse, "DANE isn't in use: the domain's MX records aren't DNSSEC-signed",
                    "For every sender that supports DANE to use it, both the domain and its mail servers need DNSSEC; MTA-STS protects mail delivery without it."));
        }

        yield return new EmailCheckSection
        {
            Title = "DANE",
            Purpose = "TLSA records that pin the mail servers' certificates or keys (needs DNSSEC)",
            QueriedName = dane.Count == 0 ? "no mail servers" : string.Join(", ", dane.Select(d => d.TlsaName)),
            Summary = dane.Any(d => d.LookupFailed) ? "TLSA lookup fails"
                : used > 0 ? $"In use on {used} of {dane.Count} mail {(dane.Count == 1 ? "server" : "servers")}" + (notChecked.Count > 0 ? $", {notChecked.Count} not checked" : string.Empty)
                : notChecked.Count > 0 ? notCheckedReasons.Count == 1 ? $"Not checked ({notCheckedReasons[0]})" : "Not checked"
                : dane.Any(d => d.SenderDecides) ? "Published, used by some senders only"
                : dane.Any(d => d.Records.Count > 0) ? "Published, not used"
                : "Not in use",
            Records = dane.SelectMany(d => d.Records.Select(r => $"{d.TlsaName}. TLSA {r.Text}")).ToList(),
            Details = dane.Select(d => new ReportRow(d.Host, d.Summary)).ToList(),
            Findings = findings,
        };
    }

    /// <summary>Lists names for a finding: the first ten, and how many more there are.</summary>
    /// <param name="names">The names.</param>
    /// <returns>The names, e.g. <c>a.example, b.example and 3 more</c>.</returns>
    internal static string NameSome(IReadOnlyCollection<string> names) =>
        string.Join(", ", names.Take(10)) + (names.Count > 10 ? $" and {names.Count - 10} more" : string.Empty);

    /// <summary>Returns a finding for a query that failed (timeout, SERVFAIL, REFUSED…).</summary>
    /// <param name="response">The response to the query.</param>
    /// <param name="what">What was looked up, for the finding's title, e.g. <c>SPF</c>.</param>
    /// <returns>The finding, or null when the query got a usable answer (NOERROR or NXDOMAIN).</returns>
    internal static Finding? LookupFailure(DnsResponse response, string what)
    {
        if (response.Status is DnsResponseStatus.NoError or DnsResponseStatus.NameError)
        {
            return null;
        }

        var advice = response.Status switch
        {
            DnsResponseStatus.Refused => "The DNS server refused the query: it isn't authoritative for this domain and doesn't resolve names for this computer.",
            DnsResponseStatus.ServerFailure => "The DNS server couldn't get an answer (broken delegation, DNSSEC failure or unreachable name servers). Mail servers will see the same.",
            DnsResponseStatus.Timeout or DnsResponseStatus.NetworkError => "Check the DNS server address and that port 53 is reachable.",
            _ => string.Empty,
        };
        return new Finding(Severity.Error, FindingCode.EmailLookupFailed, $"{what} lookup failed: {response.Describe()}",
            $"{response.QueryName} ({DnsNames.TypeName(response.QueryType)}) from {response.Server}. {advice}".TrimEnd());
    }

    /// <summary>Formats the report as plain text for tickets and e-mail.</summary>
    /// <param name="report">The report.</param>
    /// <returns>The report as plain text.</returns>
    public static string ToText(EmailReport report)
    {
        var text = new StringBuilder();
        text.AppendLine(CultureInfo.InvariantCulture, $"CertCheck email check: {report.Domain}");
        text.AppendLine(CultureInfo.InvariantCulture, $"DNS server: {report.Server}");
        foreach (var finding in report.GeneralFindings)
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"[{finding.Severity}] {finding.Title}");
        }

        foreach (var section in report.Sections)
        {
            text.AppendLine().AppendLine(CultureInfo.InvariantCulture, $"== {section.Title}: {section.Summary} ==");
            text.AppendLine(CultureInfo.InvariantCulture, $"Queried: {section.QueriedName}");
            foreach (var record in section.Records)
            {
                text.AppendLine(CultureInfo.InvariantCulture, $"  {record}");
            }

            foreach (var line in section.Tree)
            {
                text.AppendLine(CultureInfo.InvariantCulture, $"  | {line}");
            }

            foreach (var row in section.Details)
            {
                text.AppendLine(CultureInfo.InvariantCulture, $"  {row.Label}: {row.Value}");
            }

            foreach (var finding in section.Findings.OrderByDescending(f => f.Severity))
            {
                text.AppendLine(CultureInfo.InvariantCulture, $"  [{finding.Severity}] {finding.Title}");
            }
        }

        foreach (var mailTls in new[] { report.MailTls }.Concat(report.SubmissionTls).OfType<MailTlsReport>())
        {
            AppendMailTls(text, mailTls, report.Now ?? DateTimeOffset.UtcNow);
        }

        return text.ToString();
    }

    /// <summary>Appends one mail server TLS check (port 25 or a submission port) to the plain-text report.</summary>
    private static void AppendMailTls(StringBuilder text, MailTlsReport mailTls, DateTimeOffset now)
    {
        text.AppendLine().AppendLine(mailTls.Service == MailService.Relay ? "== Mail server TLS ==" : $"== Mail server TLS, {mailTls.PortText} ==");
        foreach (var finding in mailTls.GeneralFindings)
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"[{finding.Severity}] {finding.Title}");
            text.AppendLine(CultureInfo.InvariantCulture, $"  {finding.Detail}");
        }

        if (mailTls.PortBlocked)
        {
            // No address connected: the finding above says so once, as on the page, instead of a "timed out" line per
            // address.
            return;
        }

        foreach (var host in mailTls.Hosts)
        {
            text.AppendLine(CultureInfo.InvariantCulture,
                $"{host.Server.Host} ({(mailTls.Service == MailService.Relay ? MailTlsChecker.DescribeMode(mailTls.Mode) : mailTls.PortText)})");
            if (host.DaneText is { } daneText)
            {
                text.AppendLine(CultureInfo.InvariantCulture, $"  {daneText}");
            }

            foreach (var address in host.Addresses)
            {
                text.AppendLine(CultureInfo.InvariantCulture, $"  {MailTlsChecker.DescribeAddress(address, now, withBanner: true)}");
            }

            foreach (var finding in host.Findings.OrderByDescending(f => f.Severity))
            {
                text.AppendLine(CultureInfo.InvariantCulture, $"  [{finding.Severity}] {finding.Title}");
            }
        }
    }

    /// <summary>
    /// Counts the queries that got any response, to tell "server unreachable" from "records missing". Safe to use from
    /// concurrent lookups.
    /// </summary>
    /// <param name="inner">The resolver that answers the queries.</param>
    private sealed class CountingResolver(IDnsResolver inner) : IDnsResolver
    {
        private int _responses;

        /// <summary>Gets the number of queries that got a response.</summary>
        public int Responses => Volatile.Read(ref _responses);

        /// <inheritdoc />
        public string ServerDescription => inner.ServerDescription;

        /// <inheritdoc />
        public async Task<DnsResponse> QueryAsync(string name, DnsRecordType type, CancellationToken cancellationToken = default)
        {
            var response = await inner.QueryAsync(name, type, cancellationToken).ConfigureAwait(false);
            if (response.Responded)
            {
                Interlocked.Increment(ref _responses);
            }

            return response;
        }
    }
}
