using CertCheck.Core.Analysis;
using CertCheck.Core.Tls;

namespace CertCheck.Core.Email;

/// <summary>A label and value line in a report.</summary>
/// <param name="Label">The label.</param>
/// <param name="Value">The value.</param>
/// <param name="Mono">True to show the value in a monospaced font (names, records, URLs).</param>
public sealed record ReportRow(string Label, string Value, bool Mono = false);

/// <summary>The result of one email check (MX, SPF, DMARC, DKIM, MTA-STS, TLS-RPT, DNSSEC or DANE).</summary>
public sealed record EmailCheckSection
{
    /// <summary>Gets the short name, e.g. <c>SPF</c>.</summary>
    public required string Title { get; init; }

    /// <summary>Gets what the record does, e.g. "Which servers may send mail for the domain".</summary>
    public required string Purpose { get; init; }

    /// <summary>Gets the DNS name or names queried, e.g. <c>_dmarc.example.com</c>.</summary>
    public required string QueriedName { get; init; }

    /// <summary>Gets the one-line status, e.g. <c>p=reject</c> or <c>Not found</c>.</summary>
    public required string Summary { get; init; }

    /// <summary>Gets the DNS records found, as published.</summary>
    public IReadOnlyList<string> Records { get; init; } = [];

    /// <summary>Gets the label and value rows that detail the result.</summary>
    public IReadOnlyList<ReportRow> Details { get; init; } = [];

    /// <summary>Gets indented lines, e.g. the SPF include tree.</summary>
    public IReadOnlyList<string> Tree { get; init; } = [];

    /// <summary>Gets the findings of the check.</summary>
    public required IReadOnlyList<Finding> Findings { get; init; }

    /// <summary>Gets the highest severity among the findings, or OK when there are none.</summary>
    public Severity Severity => Findings.Select(f => f.Severity).DefaultIfEmpty(Severity.Ok).Max();
}

/// <summary>What to check for one mail domain.</summary>
public sealed record EmailRequest
{
    /// <summary>Gets the mail domain (an e-mail address or URL is accepted; its domain is used).</summary>
    public required string Domain { get; init; }

    /// <summary>Gets the DKIM selectors to check. When empty, a list of commonly used selectors is tried.</summary>
    public IReadOnlyList<string> DkimSelectors { get; init; } = [];

    /// <summary>Gets a value indicating whether to download and check the MTA-STS policy if a record exists.</summary>
    public bool FetchMtaStsPolicy { get; init; } = true;

    /// <summary>
    /// Gets a value indicating whether to connect to every address of every MX host on the mail port and check STARTTLS
    /// and the certificate (needs a scanner given to <see cref="EmailChecker"/>). No mail is sent.
    /// </summary>
    public bool CheckMailServerTls { get; init; } = true;

    /// <summary>
    /// Gets a value indicating whether to also check the MX hosts on the submission ports (587 with STARTTLS, 465 with
    /// TLS), as mail clients would use them. Needs a scanner given to <see cref="EmailChecker"/>.
    /// </summary>
    public bool CheckSubmissionTls { get; init; }

    /// <summary>
    /// Gets the timeout for each step of one mail server scan: connect, each SMTP reply, TLS handshake.
    /// </summary>
    public TimeSpan MailTlsTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Gets the time the check treats as now, or null for the current time. Certificate dates and DNSSEC signatures are
    /// checked at this time.
    /// </summary>
    public DateTimeOffset? Now { get; init; }
}

/// <summary>The result of the email check of one domain.</summary>
public sealed record EmailReport
{
    /// <summary>Gets the domain checked.</summary>
    public required string Domain { get; init; }
    /// <summary>Gets the DNS servers queried (see <see cref="Dns.IDnsResolver.ServerDescription"/>).</summary>
    public required string Server { get; init; }

    /// <summary>
    /// Gets the checks: MX, SPF, DMARC, DKIM, MTA-STS, TLS-RPT and, when DNSSEC was checked, DNSSEC and DANE, in that
    /// order. Empty when the domain does not exist.
    /// </summary>
    public required IReadOnlyList<EmailCheckSection> Sections { get; init; }

    /// <summary>Gets the findings that are not about one record (e.g. the domain does not exist).</summary>
    public IReadOnlyList<Finding> GeneralFindings { get; init; } = [];

    /// <summary>Gets a value indicating whether at least one query got a response.</summary>
    public bool AnyResponse { get; init; }

    /// <summary>
    /// Gets every finding of the report: the general findings, each check's, then those of the mail server TLS checks.
    /// </summary>
    public IEnumerable<Finding> AllFindings =>
        GeneralFindings.Concat(Sections.SelectMany(s => s.Findings)).Concat(MailTls?.AllFindings ?? []).Concat(SubmissionTls.SelectMany(r => r.AllFindings));

    /// <summary>Gets the domain's MTA-STS mode, which decides how serious a mail server's TLS problems are.</summary>
    public MtaStsMode MtaStsMode { get; init; } = MtaStsMode.NotConfigured;

    /// <summary>
    /// Gets the mail server TLS check, or null when it was not asked for or there was no MX host address to scan.
    /// </summary>
    public MailTlsReport? MailTls { get; init; }

    /// <summary>Gets the checks of the submission ports (587, 465), when asked for.</summary>
    public IReadOnlyList<MailTlsReport> SubmissionTls { get; init; } = [];

    /// <summary>Gets the time the check treated as now (<see cref="EmailRequest.Now"/>), or null for now.</summary>
    public DateTimeOffset? Now { get; init; }

    /// <summary>Gets the DNSSEC validation of the domain's MX records, or null when DNSSEC was not checked.</summary>
    public Dns.Dnssec.DnssecResult? Dnssec { get; init; }

    /// <summary>Gets the DANE lookups of the MX hosts, or null when DNSSEC was not checked.</summary>
    public IReadOnlyList<MailDane>? Dane { get; init; }

    /// <summary>Returns the check with the given title, e.g. <c>DMARC</c>.</summary>
    /// <param name="title">The check's <see cref="EmailCheckSection.Title"/>.</param>
    /// <returns>The check, or null when the report has none with that title.</returns>
    public EmailCheckSection? Section(string title) => Sections.FirstOrDefault(s => s.Title == title);
}

/// <summary>What a mail port is for.</summary>
public enum MailService
{
    /// <summary>Mail between servers (port 25, STARTTLS): ranked by the MTA-STS mode, matched against DANE.</summary>
    Relay,

    /// <summary>Mail clients submitting mail with STARTTLS (port 587, RFC 6409).</summary>
    Submission,

    /// <summary>Mail clients submitting mail over TLS from the first byte (port 465, RFC 8314).</summary>
    Submissions,
}

/// <summary>Display names of <see cref="MailService"/> values.</summary>
public static class MailServices
{
    /// <summary>Returns a short description of what a mail port is for, e.g. <c>submission, STARTTLS</c>.</summary>
    /// <param name="service">What the port is for.</param>
    /// <returns>The description.</returns>
    public static string Name(MailService service) => service switch
    {
        MailService.Submission => "submission, STARTTLS",
        MailService.Submissions => "submission, TLS",
        _ => "SMTP, STARTTLS",
    };
}

/// <summary>The STARTTLS scan of one address of an MX host.</summary>
/// <param name="Address">The IP address scanned.</param>
/// <param name="Scan">The scan, when it got as far as a certificate; null when it failed.</param>
/// <param name="FailureText">Why the scan failed (the scanner's message), or null.</param>
/// <param name="FailureKind">Which step failed, or null when the scan succeeded.</param>
/// <param name="Findings">This address's own findings, ranked for mail, before they are merged per host. Empty for an
/// address that did not connect when the whole check counts as "port blocked".</param>
/// <param name="Banner">The first line of the server's SMTP greeting (at most
/// <see cref="MailTlsChecker.MaxBannerLength"/> characters), when one was received.</param>
/// <param name="Dane">How the certificate matched the host's TLSA records, when senders use DANE for it.</param>
/// <param name="Service">What the port scanned is for.</param>
public sealed record MailAddressResult(string Address, TlsScanResult? Scan, string? FailureText, TlsFailureKind? FailureKind,
    IReadOnlyList<Finding> Findings, string? Banner = null, TlsaMatchResult? Dane = null, MailService Service = MailService.Relay)
{
    /// <summary>Gets the highest severity among the address's findings, or OK when there are none.</summary>
    public Severity Severity => Findings.Select(f => f.Severity).DefaultIfEmpty(Severity.Ok).Max();
}

/// <summary>The mail server TLS results of one MX host.</summary>
/// <param name="Server">The MX host, as found by the MX check.</param>
/// <param name="Addresses">One row per address scanned, in the MX check's order (at most
/// <see cref="MailTlsChecker.MaxAddressesPerHost"/>).</param>
/// <param name="Findings">The host's findings: its addresses' findings merged, an OK finding when nothing is wrong,
/// and a note when addresses were skipped.</param>
/// <param name="SkippedAddresses">Addresses beyond the limit that were not scanned.</param>
/// <param name="Dane">The host's DANE lookup, when DNSSEC was checked.</param>
public sealed record MailHostTls(MailServer Server, IReadOnlyList<MailAddressResult> Addresses, IReadOnlyList<Finding> Findings, int SkippedAddresses,
    MailDane? Dane = null)
{
    /// <summary>Gets the highest severity among the host's findings, or OK when there are none.</summary>
    public Severity Severity => Findings.Select(f => f.Severity).DefaultIfEmpty(Severity.Ok).Max();

    /// <summary>
    /// Gets the host's DANE line, e.g. <c>DANE: 3 1 1 · matches on 2 of 2 addresses</c> or <c>DANE: not in use</c>, or
    /// null when DNSSEC was not checked.
    /// </summary>
    public string? DaneText
    {
        get
        {
            if (Dane is null)
            {
                return null;
            }

            if (!Dane.Applies)
            {
                return Dane.Summary;
            }

            var checkedAddresses = Addresses.Count(a => a.Dane is not null);
            var matched = Addresses.Count(a => a.Dane?.Result == TlsaMatch.Match);
            return checkedAddresses == 0
                ? Addresses.Count > 0 && Addresses.All(a => a.FailureKind == TlsFailureKind.ConnectFailed)
                    ? $"{Dane.Summary} · not matched (port 25 couldn't be reached)"
                    : $"{Dane.Summary} · not matched (no address presented a certificate)"
                : $"{Dane.Summary} · matches on {matched} of {checkedAddresses} {(checkedAddresses == 1 ? "address" : "addresses")}";
        }
    }
}

/// <summary>The STARTTLS check of all MX hosts of a domain.</summary>
/// <param name="Mode">The domain's MTA-STS mode, which ranked the findings.</param>
/// <param name="Hosts">The MX hosts that have addresses, in MX preference order.</param>
/// <param name="PortBlocked">True when no address accepted a connection (the network likely blocks the port).</param>
/// <param name="GeneralFindings">Findings about the check as a whole (e.g. port blocked).</param>
/// <param name="Port">The port checked.</param>
/// <param name="Service">What the port is for.</param>
public sealed record MailTlsReport(MtaStsMode Mode, IReadOnlyList<MailHostTls> Hosts, bool PortBlocked, IReadOnlyList<Finding> GeneralFindings,
    int Port = 25, MailService Service = MailService.Relay)
{
    /// <summary>
    /// Gets the port and what it is for: <c>port 25 (SMTP, STARTTLS)</c>, <c>port 587 (submission, STARTTLS)</c> or
    /// <c>port 465 (submission, TLS)</c>.
    /// </summary>
    public string PortText => $"port {Port} ({MailServices.Name(Service)})";

    /// <summary>
    /// Gets the general findings, then every host's findings with the host's name added to the title when it does not
    /// already say it, so that a finding listed with those of other hosts still says which mail server it is about.
    /// </summary>
    public IEnumerable<Finding> AllFindings =>
        GeneralFindings.Concat(Hosts.SelectMany(h => h.Findings.Select(f => NameHost(f, h.Server.Host))));

    /// <summary>Adds the host's name to a finding's title, unless the title already contains it.</summary>
    private static Finding NameHost(Finding finding, string host) =>
        finding.Title.Contains(host, StringComparison.OrdinalIgnoreCase) ? finding : finding with { Title = $"{finding.Title} ({host})" };
}

/// <summary>Parses <c>tag=value; tag=value</c> lists (DMARC, DKIM, MTA-STS and TLS-RPT records).</summary>
public static class TagList
{
    /// <summary>Splits a record into its tags and the parts that are not <c>name=value</c>.</summary>
    /// <param name="record">The record text.</param>
    /// <returns>The tags in order (names lower-cased, values trimmed), and the invalid parts.</returns>
    public static (List<KeyValuePair<string, string>> Tags, List<string> Invalid) Parse(string record)
    {
        var tags = new List<KeyValuePair<string, string>>();
        var invalid = new List<string>();
        foreach (var part in record.Split(';'))
        {
            var text = part.Trim();
            if (text.Length == 0)
            {
                continue;
            }

            var equals = text.IndexOf('=');
            if (equals <= 0)
            {
                invalid.Add(text);
                continue;
            }

            tags.Add(new(text[..equals].Trim().ToLowerInvariant(), text[(equals + 1)..].Trim()));
        }

        return (tags, invalid);
    }

    /// <summary>Returns the value of the first tag with the given name.</summary>
    /// <param name="tags">The tags, as returned by <see cref="Parse"/>.</param>
    /// <param name="name">The tag name, lower-case.</param>
    /// <returns>The value, or null when there is no such tag.</returns>
    public static string? Get(this List<KeyValuePair<string, string>> tags, string name) =>
        tags.FirstOrDefault(t => t.Key == name).Value;

    /// <summary>
    /// Returns whether a record's first tag is <c>v=<paramref name="version"/></c>, ignoring case and spaces.
    /// </summary>
    /// <param name="record">The record text.</param>
    /// <param name="version">The version expected, e.g. <c>STSv1</c>.</param>
    /// <returns>True when the record starts with that version tag.</returns>
    public static bool StartsWithVersion(string record, string version)
    {
        var first = record.TrimStart().Split(';', 2)[0].Replace(" ", string.Empty, StringComparison.Ordinal);
        return first.Equals("v=" + version, StringComparison.OrdinalIgnoreCase);
    }
}
