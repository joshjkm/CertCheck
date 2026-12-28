using System.Collections.ObjectModel;
using CertCheck.App.Services;
using CertCheck.Core.Analysis;
using CertCheck.Core.Dns;
using CertCheck.Core.Dns.Dnssec;
using CertCheck.Core.Email;
using CertCheck.Core.Revocation;
using CertCheck.Core.Tls;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CertCheck.App.ViewModels;

/// <summary>One card on the Email page (MX, SPF, DMARC…).</summary>
/// <param name="section">The check of one record type.</param>
public sealed class EmailSectionViewModel(EmailCheckSection section) : SeverityItem
{
    /// <summary>Gets the check shown on the card.</summary>
    public EmailCheckSection Section { get; } = section;
    /// <inheritdoc />
    public override Severity Severity => Section.Severity;
    /// <summary>Gets the card's title, e.g. "SPF".</summary>
    public string Title => Section.Title;
    /// <summary>Gets what the record does, e.g. "Which servers may send mail for the domain".</summary>
    public string Purpose => Section.Purpose;
    /// <summary>Gets the DNS names queried, e.g. "_dmarc.example.com".</summary>
    public string QueriedName => Section.QueriedName;
    /// <summary>Gets the one-line status, e.g. "p=reject" or "Not found".</summary>
    public string Summary => Section.Summary;
    /// <summary>Gets the DNS records found, as published.</summary>
    public IReadOnlyList<string> Records => Section.Records;
    /// <summary>Gets the rows of the card's details table.</summary>
    public IReadOnlyList<DetailRow> Details { get; } = section.Details.Select(d => new DetailRow(d.Label, d.Value, d.Mono)).ToList();
    /// <summary>Gets the indented lines of the card, e.g. the SPF include tree, as one text.</summary>
    public string TreeText => string.Join("\n", Section.Tree);
    /// <summary>Gets the card's findings, in display order.</summary>
    public IReadOnlyList<FindingViewModel> Findings { get; } = FindingViewModel.Sort(section.Findings).ToList();

    /// <summary>Gets a value indicating whether records were found.</summary>
    public bool HasRecords => Records.Count > 0;
    /// <summary>Gets a value indicating whether the card has detail rows.</summary>
    public bool HasDetails => Details.Count > 0;
    /// <summary>Gets a value indicating whether the card has indented lines.</summary>
    public bool HasTree => Section.Tree.Count > 0;
    /// <summary>Gets a value indicating whether the card has findings.</summary>
    public bool HasFindings => Findings.Count > 0;
}

/// <summary>A line of a mail server card.</summary>
public abstract class MailRowViewModel : SeverityItem
{
    /// <summary>Gets the line's text.</summary>
    public abstract string Text { get; }

    /// <summary>Gets the row's tooltip, or null for none.</summary>
    public virtual string? BannerTip => null;
}

/// <summary>One address of a mail server on the Email page: the STARTTLS result in one line.</summary>
/// <param name="result">The result of the address.</param>
/// <param name="now">The time the certificate's expiry is counted from.</param>
/// <param name="port">Shown in front of the line when the card lists several ports; null otherwise.</param>
public sealed class MailAddressRowViewModel(MailAddressResult result, DateTimeOffset now, int? port = null) : MailRowViewModel
{
    /// <summary>Gets the result of the address.</summary>
    public MailAddressResult Result { get; } = result;
    /// <inheritdoc />
    public override Severity Severity => Result.Severity;
    /// <summary>Gets the IP address.</summary>
    public string Address => Result.Address;

    /// <summary>
    /// Gets the line, "192.0.2.1 · STARTTLS yes · TLS 1.3 · expires 2027-02-01 (68 d) · name ✔ · chain ✔" or why the
    /// scan failed: the same line as in the copied report, with "587 · " in front when the card lists several ports.
    /// </summary>
    public override string Text { get; } = (port is { } p ? $"{p} · " : string.Empty) + MailTlsChecker.DescribeAddress(result, now);

    /// <summary>Gets the server's SMTP greeting, shown as the row's tooltip; null when it sent none.</summary>
    public override string? BannerTip { get; } = result.Banner is { } banner ? $"SMTP greeting: {banner}" : null;
}

/// <summary>A row for a port that no address of the host serves: one line instead of a failure per address.</summary>
/// <param name="port">The port.</param>
/// <param name="refused">Whether no address accepted a connection, rather than accepting and then closing it.</param>
public sealed class MailPortClosedRowViewModel(int port, bool refused = true) : MailRowViewModel
{
    /// <summary>Gets the row's severity, which is always Info.</summary>
    public override Severity Severity => Severity.Info;

    /// <summary>Gets the line, saying whether the port is closed or closes the connections it accepts.</summary>
    public override string Text { get; } = refused
        ? $"{port} · not open (no address accepted a connection)"
        : $"{port} · not usable (connections are accepted, then closed)";
}

/// <summary>One mail server (MX host) of the Mail server TLS section: its addresses, then its findings.</summary>
public sealed class MailHostViewModel : SeverityItem
{
    /// <summary>Initializes a new instance for a host checked on port 25 only.</summary>
    /// <param name="host">The host's results.</param>
    /// <param name="mode">The domain's MTA-STS mode.</param>
    /// <param name="now">The time the certificates' expiry is counted from; null for the current time.</param>
    public MailHostViewModel(MailHostTls host, MtaStsMode mode, DateTimeOffset? now = null)
        : this(host.Server.Host, [(new MailTlsReport(mode, [host], false, []), host)], now)
    {
    }

    /// <summary>
    /// Initializes a new instance for a host checked on several ports: the rows of each port, then all the findings.
    /// </summary>
    /// <param name="host">The host name.</param>
    /// <param name="parts">The port reports the host appears in (port 25 first), with its results in each.</param>
    /// <param name="now">The time the certificates' expiry is counted from; null for the current time.</param>
    public MailHostViewModel(string host, IReadOnlyList<(MailTlsReport Report, MailHostTls Host)> parts, DateTimeOffset? now = null)
    {
        Host = host;
        var at = now ?? DateTimeOffset.UtcNow;
        var relay = parts.FirstOrDefault(p => p.Report.Service == MailService.Relay);
        ModeText = relay.Report is { } relayReport ? MailTlsChecker.DescribeMode(relayReport.Mode) : "Submission ports";
        DaneText = relay.Host?.DaneText;
        var several = parts.Count > 1;
        var rows = new List<MailRowViewModel>();
        foreach (var (report, hostTls) in parts)
        {
            if (report.Service != MailService.Relay && hostTls.Findings.Any(f => f.Code == FindingCode.MailTlsPortClosed))
            {
                rows.Add(new MailPortClosedRowViewModel(report.Port, hostTls.Addresses.All(a => a.FailureKind == TlsFailureKind.ConnectFailed)));
                continue;
            }

            rows.AddRange(hostTls.Addresses.Select(a => new MailAddressRowViewModel(a, at, several ? report.Port : null)));
        }

        Rows = rows;

        // Skipped addresses are one of the host's findings (Info), so they aren't noted separately.
        _findings = parts.SelectMany(p => p.Host.Findings).ToList();
        Findings = FindingViewModel.Sort(_findings).ToList();
    }

    private readonly IReadOnlyList<Finding> _findings;

    /// <summary>Gets the severity of the host's worst finding on any port, or OK when there are none.</summary>
    public override Severity Severity => _findings.Select(f => f.Severity).DefaultIfEmpty(Severity.Ok).Max();
    /// <summary>Gets the host name.</summary>
    public string Host { get; }
    /// <summary>
    /// Gets the MTA-STS line, e.g. "MTA-STS: enforce", or "Submission ports" when the host wasn't checked on port 25.
    /// </summary>
    public string ModeText { get; }

    /// <summary>
    /// Gets the DANE line, e.g. "DANE: 3 1 1 · matches on 2 of 2 addresses"; null when DNSSEC wasn't checked.
    /// </summary>
    public string? DaneText { get; }

    /// <summary>Gets a value indicating whether there is a DANE line.</summary>
    public bool HasDane => DaneText is not null;

    /// <summary>
    /// Gets one row per address and port (<see cref="MailAddressRowViewModel"/>), or one for a port that isn't open.
    /// </summary>
    public IReadOnlyList<MailRowViewModel> Rows { get; }
    /// <summary>Gets the host's findings on every port, in display order.</summary>
    public IReadOnlyList<FindingViewModel> Findings { get; }
    /// <summary>Gets a value indicating whether the host has findings.</summary>
    public bool HasFindings => Findings.Count > 0;
}

/// <summary>"Email": MX, SPF, DMARC, DKIM, MTA-STS and TLS-RPT for a domain.</summary>
public sealed partial class EmailViewModel : ViewModelBase
{
    private readonly IPlatformServices _platform;
    private readonly Func<ITrustStore> _trustStore;
    private readonly DnsResolverFactory _resolverFactory;
    private readonly IRevocationTransport? _revocationTransport;
    private EmailReport? _report;

    /// <summary>Initializes a new instance of the <see cref="EmailViewModel"/> class.</summary>
    /// <param name="platform">The platform services, for the clipboard.</param>
    /// <param name="history">The recently used DNS servers, shared by every DNS page.</param>
    /// <param name="trustStore">
    /// Returns the trust store that MTA-STS policy servers and mail server certificates are checked against.
    /// </param>
    /// <param name="resolverFactory">Creates the DNS resolvers (default: CertCheck's own DNS client).</param>
    /// <param name="revocationTransport">
    /// Network access for OCSP and CRL checks of the mail server certificates (optional).
    /// </param>
    public EmailViewModel(IPlatformServices platform, DnsServerHistory history, Func<ITrustStore> trustStore,
        DnsResolverFactory? resolverFactory = null, IRevocationTransport? revocationTransport = null)
    {
        _platform = platform;
        _trustStore = trustStore;
        _revocationTransport = revocationTransport;
        _resolverFactory = resolverFactory ?? DnsClientResolver.CreateAsync;
        DnsServer = new DnsServerChoice(history);
    }

    /// <summary>Gets or sets the timeout of each DNS query.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Gets or sets the factory that creates the DNSSEC validator for a check, asking the page's DNS server. Null turns
    /// the DNSSEC card off (tests that don't set it make no DNSSEC queries).
    /// </summary>
    public Func<DnsResolverOptions, CancellationToken, Task<DnssecValidator>>? DnssecFactory { get; set; }

    /// <summary>
    /// Gets or sets the function that returns the Public Suffix List in use, for DMARC's Organizational Domain; null
    /// uses the built-in copy.
    /// </summary>
    public Func<PublicSuffixList?>? PublicSuffixes { get; set; }

    /// <summary>Gets or sets the port of the MTA-STS policy servers (tests use a local server).</summary>
    public int MtaStsPort { get; set; } = 443;

    /// <summary>Gets or sets the SMTP port of the mail servers (tests use a local server).</summary>
    public int MailPort { get; set; } = 25;

    /// <summary>Gets or sets the STARTTLS submission port (tests use a local server).</summary>
    public int SubmissionPort { get; set; } = 587;

    /// <summary>Gets or sets the TLS submission port (tests use a local server).</summary>
    public int SubmissionsPort { get; set; } = 465;

    /// <summary>Gets the findings about the submission ports as a whole (e.g. not open on any mail server).</summary>
    public ObservableCollection<FindingViewModel> PortNotes { get; } = [];

    /// <summary>Gets a value indicating whether there are findings about the submission ports as a whole.</summary>
    public bool HasPortNotes => PortNotes.Count > 0;

    /// <summary>Gets or sets the timeout of each step of one mail server scan.</summary>
    public TimeSpan MailTlsTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>Gets the DNS server box.</summary>
    public DnsServerChoice DnsServer { get; }

    /// <summary>Gets or sets the domain to check.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(CheckCommand))]
    private string _domain = string.Empty;

    /// <summary>Gets or sets the DKIM selectors to look up, as typed.</summary>
    [ObservableProperty] private string _selectors = string.Empty;
    /// <summary>Gets or sets a value indicating whether the MTA-STS policy file is downloaded and checked.</summary>
    [ObservableProperty] private bool _fetchMtaStsPolicy = true;
    /// <summary>Gets or sets a value indicating whether the MX hosts are checked for STARTTLS on port 25.</summary>
    [ObservableProperty] private bool _checkMailServerTls = true;

    /// <summary>
    /// Gets or sets a value indicating whether the MX hosts are also checked on the submission ports 587 (STARTTLS) and
    /// 465 (TLS).
    /// </summary>
    [ObservableProperty] private bool _checkSubmissionPorts = true;
    /// <summary>Gets or sets the error shown when the check fails, or null.</summary>
    [ObservableProperty] private string? _errorMessage;
    /// <summary>Gets or sets the progress or status line, or null.</summary>
    [ObservableProperty] private string? _status;
    /// <summary>Gets or sets a value indicating whether a result is shown.</summary>
    [ObservableProperty] private bool _hasResult;
    /// <summary>Gets or sets the verdict of the result shown.</summary>
    [ObservableProperty] private VerdictViewModel? _verdict;

    /// <summary>Gets the cards of the left column: MX, SPF, DKIM and DNSSEC.</summary>
    public ObservableCollection<EmailSectionViewModel> LeftSections { get; } = [];

    /// <summary>Gets the cards of the right column: DMARC, MTA-STS and TLS-RPT.</summary>
    public ObservableCollection<EmailSectionViewModel> RightSections { get; } = [];

    /// <summary>Gets all the findings of the result, in display order.</summary>
    public ObservableCollection<FindingViewModel> Findings { get; } = [];

    /// <summary>
    /// Gets the mail servers of the Mail server TLS section: one card per MX host with the ports where something
    /// answered (empty when it wasn't checked, or no port answered).
    /// </summary>
    public ObservableCollection<MailHostViewModel> MailHosts { get; } = [];

    /// <summary>
    /// Gets or sets a value indicating whether the Mail server TLS section is shown: there are mail servers, or a note
    /// why there are none.
    /// </summary>
    [ObservableProperty] private bool _hasMailTls;

    /// <summary>
    /// Gets or sets the note shown when no mail server accepted a connection on port 25 (the port looks blocked); null
    /// otherwise.
    /// </summary>
    [ObservableProperty] private string? _mailTlsNote;

    /// <summary>Returns whether a domain is entered.</summary>
    private bool CanCheck() => !string.IsNullOrWhiteSpace(Domain);

    /// <summary>
    /// Checks the domain's mail records and, when asked, its mail servers' TLS, DNSSEC and DANE, and shows the result.
    /// </summary>
    [RelayCommand(CanExecute = nameof(CanCheck), IncludeCancelCommand = true)]
    private async Task CheckAsync(CancellationToken cancellationToken)
    {
        ErrorMessage = null;
        var checkMailTls = CheckMailServerTls;
        Status = $"Checking MX, SPF, DMARC, DKIM, MTA-STS and TLS-RPT records{(DnssecFactory is null ? string.Empty : ", DNSSEC and DANE")} with {(DnsServer.Server ?? DnsServer.Placeholder)}"
            + (checkMailTls || CheckSubmissionPorts
                ? $" and mail server TLS on port{(checkMailTls && CheckSubmissionPorts ? $"s {MailPort}, {SubmissionPort} and {SubmissionsPort}" : checkMailTls ? $" {MailPort}" : $"s {SubmissionPort} and {SubmissionsPort}")} (this can take a while if the network blocks them)…"
                : "…");
        try
        {
            // The page can be edited while the check runs: it uses what was entered when it started.
            var options = DnsServer.Options(new DnsResolverOptions { Timeout = Timeout });
            var request = new EmailRequest
            {
                Domain = Domain,
                DkimSelectors = DkimAnalyzer.ParseSelectors(Selectors),
                FetchMtaStsPolicy = FetchMtaStsPolicy,
                CheckMailServerTls = checkMailTls,
                CheckSubmissionTls = CheckSubmissionPorts,
                MailTlsTimeout = MailTlsTimeout,
            };
            var resolver = await _resolverFactory(options, cancellationToken);
            var fetcher = new HttpMtaStsPolicyFetcher(resolver, _trustStore()) { Port = MtaStsPort };
            var dnssec = DnssecFactory is null ? null : await DnssecFactory(options, cancellationToken);
            var checker = new EmailChecker(resolver, fetcher, new TlsScanner(_trustStore(), _revocationTransport), dnssec)
            {
                MailPort = MailPort,
                SubmissionPort = SubmissionPort,
                SubmissionsPort = SubmissionsPort,
                PublicSuffixes = PublicSuffixes?.Invoke(),
            };
            var report = await Task.Run(() => checker.CheckAsync(request, cancellationToken), cancellationToken);
            Apply(report);
            if (report.AnyResponse)
            {
                DnsServer.Remember(options.Server);
            }

            Status = null;
        }
        catch (OperationCanceledException)
        {
            Status = "Check cancelled.";
        }
        catch (DnsInputException ex)
        {
            ErrorMessage = ex.Message;
            Status = null;
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Check failed: {ex.Message}";
            Status = null;
        }
    }

    /// <summary>
    /// Shows a check's report: the record cards, the mail server cards and notes, the findings and the verdict.
    /// </summary>
    private void Apply(EmailReport report)
    {
        _report = report;
        LeftSections.Clear();
        RightSections.Clear();
        foreach (var section in report.Sections)
        {
            (section.Title is "MX" or "SPF" or "DKIM" or "DNSSEC" ? LeftSections : RightSections).Add(new EmailSectionViewModel(section));
        }

        var all = report.AllFindings.ToList();
        Findings.Clear();
        foreach (var finding in FindingViewModel.Sort(all))
        {
            Findings.Add(finding);
        }

        MailHosts.Clear();
        var mailTls = report.MailTls;
        MailTlsNote = mailTls is { PortBlocked: true } ? string.Join(" ", mailTls.GeneralFindings.Select(f => $"{f.Title}. {f.Detail}")) : null;
        PortNotes.Clear();
        foreach (var note in report.SubmissionTls.Where(r => r.PortBlocked).SelectMany(r => r.GeneralFindings))
        {
            PortNotes.Add(new FindingViewModel(note));
        }

        // One card per MX host with the ports where something answered; a port nothing answered on is a note above
        // instead.
        var reports = new[] { mailTls }.Concat(report.SubmissionTls).OfType<MailTlsReport>().Where(r => !r.PortBlocked).ToList();
        var now = report.Now ?? DateTimeOffset.UtcNow;
        foreach (var host in reports.SelectMany(r => r.Hosts).Select(h => h.Server.Host).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var hostParts = reports.Select(r => (Report: r, Host: r.Hosts.FirstOrDefault(h => string.Equals(h.Server.Host, host, StringComparison.OrdinalIgnoreCase))))
                .Where(p => p.Host is not null).Select(p => (p.Report, p.Host!)).ToList();
            MailHosts.Add(new MailHostViewModel(host, hostParts, now));
        }

        if (MailTlsNote is not null && MailHosts.Count > 0)
        {
            MailTlsNote += " The submission ports below were checked and show the servers' certificates.";
        }

        OnPropertyChanged(nameof(HasPortNotes));
        HasMailTls = MailHosts.Count > 0 || MailTlsNote is not null || PortNotes.Count > 0;

        var parts = report.Sections.Select(s => s.Title).Concat(mailTls is null ? [] : ["mail server TLS"]).ToList();
        var checkedRecords = parts.Count <= 1 ? string.Join(string.Empty, parts) : $"{string.Join(", ", parts.SkipLast(1))} or {parts[^1]}";
        Verdict = VerdictViewModel.FromFindings(all, $"Email for {report.Domain} looks good",
            $"No problems found in {checkedRecords}. Items marked (i) are optional improvements.");
        HasResult = true;
    }

    /// <summary>Copies the report of the result to the clipboard as text.</summary>
    [RelayCommand]
    private async Task CopyReportAsync()
    {
        if (_report is not null)
        {
            Status = await _platform.TryCopyTextAsync(EmailChecker.ToText(_report),
                "The report was copied to the clipboard.");
        }
    }
}
