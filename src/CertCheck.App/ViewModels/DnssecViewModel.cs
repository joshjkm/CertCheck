using System.Collections.ObjectModel;
using CertCheck.App.Services;
using CertCheck.Core.Analysis;
using CertCheck.Core.Dns;
using CertCheck.Core.Dns.Dnssec;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CertCheck.App.ViewModels;

/// <summary>A record type the DNSSEC page can check.</summary>
/// <param name="Title">The type's name, shown in the list.</param>
/// <param name="Type">The type's number.</param>
public sealed record DnssecTypeOption(string Title, int Type)
{
    /// <inheritdoc />
    public override string ToString() => Title;
}

/// <summary>One line of a DNSSEC card (a DS, key, signature or record) with its severity.</summary>
/// <param name="text">The line's text.</param>
/// <param name="severity">The line's severity.</param>
public sealed class DnssecLineViewModel(string text, Severity severity) : SeverityItem
{
    /// <summary>Gets the line's text.</summary>
    public string Text { get; } = text;
    /// <inheritdoc />
    public override Severity Severity { get; } = severity;
}

/// <summary>Maps DNSSEC statuses to the page's severities.</summary>
internal static class DnssecSeverity
{
    /// <summary>Returns the severity of a validation status.</summary>
    /// <param name="status">The status.</param>
    /// <returns>OK for secure, Info for unsigned, Warning for indeterminate, and Error for bogus.</returns>
    public static Severity Of(DnssecStatus status) => status switch
    {
        DnssecStatus.Secure => Severity.Ok,
        DnssecStatus.Insecure => Severity.Info,
        DnssecStatus.Indeterminate => Severity.Warning,
        _ => Severity.Error,
    };

    /// <summary>Returns the severity of a signature's state.</summary>
    /// <param name="state">The state.</param>
    /// <returns>OK for a valid signature, otherwise Error.</returns>
    public static Severity Of(SignatureState state) => state == SignatureState.Valid ? Severity.Ok : Severity.Error;

    /// <summary>Builds the line for an RRSIG.</summary>
    /// <param name="signature">The signature.</param>
    /// <returns>The line, with the severity of the signature's state.</returns>
    public static DnssecLineViewModel Signature(SignatureInfo signature) => new(DnssecReport.SignatureText(signature), Of(signature.State));
}

/// <summary>One zone of the chain of trust.</summary>
/// <param name="zone">The zone's link in the chain.</param>
public sealed class DnssecZoneViewModel(ZoneLink zone) : SeverityItem
{
    /// <summary>Gets the zone's link in the chain.</summary>
    public ZoneLink Zone { get; } = zone;
    /// <inheritdoc />
    public override Severity Severity => DnssecSeverity.Of(Zone.Status);
    /// <summary>Gets the zone's title.</summary>
    public string Title => DnssecReport.ZoneTitle(Zone.Zone);
    /// <summary>Gets the zone's validation status as text.</summary>
    public string StatusText => DnssecReport.StatusText(Zone.Status);
    /// <summary>Gets the reason for the status, as a sentence.</summary>
    public string Reason => DnssecReport.Sentence(Zone.Reason);

    /// <summary>
    /// Gets the card's lines: the DS records (Info when the algorithm isn't supported, Warning when no key matches),
    /// their signatures, the DNSKEYs and their signatures, any CDS and CDNSKEY records, and the NSEC3 parameters.
    /// </summary>
    public IReadOnlyList<DnssecLineViewModel> Lines { get; } =
    [
        .. zone.Ds.Select(d => new DnssecLineViewModel(DnssecReport.DsText(d),
            !d.Supported ? Severity.Info : d.MatchedKeyTag is null ? Severity.Warning : Severity.Ok)),
        .. zone.DsSignatures.Select(DnssecSeverity.Signature),
        .. zone.Keys.Select(k => new DnssecLineViewModel(DnssecReport.KeyText(k), Severity.Info)),
        .. zone.KeySignatures.Select(DnssecSeverity.Signature),
        .. zone.Cds.Concat(zone.Cdnskey).Select(r => new DnssecLineViewModel(r.ToString(), Severity.Info)),
        .. zone.Nsec3 is { } p ? [new DnssecLineViewModel(DnssecReport.Nsec3Text(p), Severity.Info)] : Array.Empty<DnssecLineViewModel>(),
    ];

    /// <summary>Gets a value indicating whether the card has lines.</summary>
    public bool HasLines => Lines.Count > 0;
    /// <summary>Gets the zone's findings, in display order.</summary>
    public IReadOnlyList<FindingViewModel> Findings { get; } = FindingViewModel.Sort(zone.Findings).ToList();
    /// <summary>Gets a value indicating whether the zone has findings.</summary>
    public bool HasFindings => Findings.Count > 0;
}

/// <summary>One RRset of the answer, or the proof of a negative answer.</summary>
public sealed class DnssecAnswerViewModel : SeverityItem
{
    /// <summary>Initializes a new instance for an RRset of the answer: its records, then their signatures.</summary>
    /// <param name="rrset">The RRset and its validation.</param>
    public DnssecAnswerViewModel(RrsetResult rrset)
    {
        Severity = DnssecSeverity.Of(rrset.Status);
        Title = $"{rrset.Owner} {RrType.Name(rrset.Type)}";
        StatusText = DnssecReport.StatusText(rrset.Status);
        Reason = DnssecReport.Sentence(rrset.Reason);
        Lines = [.. rrset.Records.Select(r => new DnssecLineViewModel(r.ToString(), Severity.Info)), .. rrset.Signatures.Select(DnssecSeverity.Signature)];
        Findings = FindingViewModel.Sort(rrset.Findings).ToList();
    }

    /// <summary>
    /// Initializes a new instance for the proof that the name (NXDOMAIN) or the type (NODATA) doesn't exist: the
    /// proof's records, then their signatures.
    /// </summary>
    /// <param name="denial">The proof and its validation.</param>
    public DnssecAnswerViewModel(DenialInfo denial)
    {
        Severity = DnssecSeverity.Of(denial.Status);
        Title = denial.NameError ? $"{denial.Name}: doesn't exist (NXDOMAIN)" : $"{denial.Name}: no {RrType.Name(denial.Type)} records (NODATA)";
        StatusText = DnssecReport.StatusText(denial.Status);
        Reason = DnssecReport.Sentence(denial.Reason);
        Lines =
        [
            .. denial.Records.Where(r => r.Type != RrType.RRSIG).Select(r => new DnssecLineViewModel(r.ToString(), Severity.Info)),
            .. denial.Signatures.Select(DnssecSeverity.Signature),
        ];
        Findings = FindingViewModel.Sort(denial.Findings).ToList();
    }

    /// <inheritdoc />
    public override Severity Severity { get; }
    /// <summary>Gets the card's title, e.g. "example.com A" or "example.com: doesn't exist (NXDOMAIN)".</summary>
    public string Title { get; }
    /// <summary>Gets the validation status as text.</summary>
    public string StatusText { get; }
    /// <summary>Gets the reason for the status, as a sentence.</summary>
    public string Reason { get; }
    /// <summary>Gets the card's lines: the records, then their signatures.</summary>
    public IReadOnlyList<DnssecLineViewModel> Lines { get; }
    /// <summary>Gets a value indicating whether the card has lines.</summary>
    public bool HasLines => Lines.Count > 0;
    /// <summary>Gets the findings, in display order.</summary>
    public IReadOnlyList<FindingViewModel> Findings { get; }
    /// <summary>Gets a value indicating whether there are findings.</summary>
    public bool HasFindings => Findings.Count > 0;
}

/// <summary>The name servers of the zone that holds the name, each checked directly.</summary>
/// <param name="report">The check of the zone's name servers.</param>
public sealed class DnssecServersViewModel(ZoneServerReport report) : SeverityItem
{
    /// <summary>Gets the severity of the worst finding, or OK when there are none.</summary>
    public override Severity Severity => report.AllFindings.Select(f => f.Severity).DefaultIfEmpty(Severity.Ok).Max();
    /// <summary>Gets the card's title, e.g. "Name servers of example.com".</summary>
    public string Title => $"Name servers of {report.Zone}";

    /// <summary>Gets the line comparing the name servers the parent delegates to with those the zone lists.</summary>
    public string Subtitle =>
        $"Delegated by the parent: {Names(report.ParentNameServers)} · listed by the zone: {Names(report.ZoneNameServers)}";

    /// <summary>Gets one row per name server address, with its result.</summary>
    public IReadOnlyList<DnssecLineViewModel> Rows { get; } =
        report.Servers.Select(s => new DnssecLineViewModel(DnssecReport.ServerText(s), s.Severity)).ToList();

    /// <summary>Gets a value indicating whether there are rows.</summary>
    public bool HasRows => Rows.Count > 0;
    /// <summary>Gets the findings, in display order.</summary>
    public IReadOnlyList<FindingViewModel> Findings { get; } = FindingViewModel.Sort(report.AllFindings).ToList();
    /// <summary>Gets a value indicating whether there are findings.</summary>
    public bool HasFindings => Findings.Count > 0;

    /// <summary>Returns the names as a comma-separated list, or "none found".</summary>
    private static string Names(IReadOnlyList<DnsName> names) => names.Count == 0 ? "none found" : string.Join(", ", names);
}

/// <summary>"DNSSEC": validates a name from the root trust anchors and shows every link of the chain.</summary>
public sealed partial class DnssecViewModel : ViewModelBase
{
    private readonly IPlatformServices _platform;
    private readonly ISettingsStore? _settings;
    private readonly Func<DnssecRequest, CancellationToken, Task<DnssecResult>> _check;
    private DnssecResult? _result;
    /// <summary>
    /// Counts the names opened from other pages: one that waited for a running check to stop is dropped when another was
    /// opened meanwhile.
    /// </summary>
    private int _opened;

    /// <summary>Initializes a new instance of the <see cref="DnssecViewModel"/> class.</summary>
    /// <param name="platform">The platform services, for the clipboard.</param>
    /// <param name="history">The recently used DNS servers, shared by every DNS page.</param>
    /// <param name="check">
    /// Runs the check (default: <see cref="DnssecChecker"/> with CertCheck's own DNS client).
    /// </param>
    /// <param name="settings">Keeps the "check each name server" option; null to keep it in memory only.</param>
    public DnssecViewModel(IPlatformServices platform, DnsServerHistory history, Func<DnssecRequest, CancellationToken, Task<DnssecResult>>? check = null,
        ISettingsStore? settings = null)
    {
        _platform = platform;
        _settings = settings;
        _checkServers = settings?.Settings.DnssecCheckServers ?? true;
        _check = check ?? new DnssecChecker().CheckAsync;
        DnsServer = new DnsServerChoice(history);
        TypeOptions = new[] { RrType.A, RrType.AAAA, RrType.MX, RrType.TXT, RrType.NS, RrType.SOA, RrType.DNSKEY, RrType.DS, RrType.CAA, RrType.TLSA, RrType.CNAME, RrType.SRV, RrType.PTR }
            .Select(t => new DnssecTypeOption(RrType.Name(t), t)).ToList();
        _selectedType = TypeOptions[0];
    }

    /// <summary>Gets or sets the timeout of each DNS query.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>Gets the DNS server box.</summary>
    public DnsServerChoice DnsServer { get; }

    /// <summary>Gets the record types the page can check.</summary>
    public IReadOnlyList<DnssecTypeOption> TypeOptions { get; }

    /// <summary>Gets or sets the name to check.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(CheckCommand))]
    private string _name = string.Empty;

    /// <summary>Gets or sets the record type to check.</summary>
    [ObservableProperty] private DnssecTypeOption _selectedType;
    /// <summary>Gets or sets the error shown when the check fails, or null.</summary>
    [ObservableProperty] private string? _errorMessage;
    /// <summary>Gets or sets the progress or status line, or null.</summary>
    [ObservableProperty] private string? _status;
    /// <summary>Gets or sets a value indicating whether a result is shown.</summary>
    [ObservableProperty] private bool _hasResult;
    /// <summary>Gets or sets the verdict of the result shown.</summary>
    [ObservableProperty] private VerdictViewModel? _verdict;
    /// <summary>Gets or sets the title of the result: the name and type checked.</summary>
    [ObservableProperty] private string? _resultTitle;
    /// <summary>
    /// Gets or sets the line saying where the data came from and whether the resolver set the AD flag.
    /// </summary>
    [ObservableProperty] private string? _sourceText;

    /// <summary>Gets or sets a value indicating whether each name server of the zone is also asked directly.</summary>
    [ObservableProperty] private bool _checkServers;

    /// <summary>Gets or sets the card of the zone's name servers, or null when they weren't checked.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasServers))]
    private DnssecServersViewModel? _servers;

    /// <summary>Gets a value indicating whether the zone's name servers were checked.</summary>
    public bool HasServers => Servers is not null;

    /// <summary>Gets the zones of the chain of trust, from the root down.</summary>
    public ObservableCollection<DnssecZoneViewModel> Zones { get; } = [];
    /// <summary>Gets the answer's RRsets, then the proof of a negative answer.</summary>
    public ObservableCollection<DnssecAnswerViewModel> Answer { get; } = [];
    /// <summary>Gets the findings of the result, in display order.</summary>
    public ObservableCollection<FindingViewModel> Findings { get; } = [];

    /// <summary>
    /// Fills in a name and type (e.g. from DNS Lookup) and runs the check. A check that is running is cancelled, and the
    /// new one starts once it has stopped, unless another name is opened meanwhile.
    /// </summary>
    /// <param name="name">The name to check.</param>
    /// <param name="type">The record type's number; the first type in the list when the page can't check it.</param>
    public async Task OpenAsync(string name, int type)
    {
        var opened = ++_opened;
        Name = name;
        SelectedType = TypeOptions.FirstOrDefault(o => o.Type == type) ?? TypeOptions[0];
        if (CheckCommand.IsRunning && CheckCommand.ExecutionTask is { } running)
        {
            // CheckAsync catches its exceptions, so this only waits.
            CheckCommand.Cancel();
            await running;
        }

        if (opened == _opened && CheckCommand.CanExecute(null))
        {
            await CheckCommand.ExecuteAsync(null);
        }
    }

    /// <summary>Returns whether a name is entered.</summary>
    private bool CanCheck() => !string.IsNullOrWhiteSpace(Name);

    /// <summary>
    /// Validates the name and type from the root trust anchors, saves the name server option, and shows the result.
    /// </summary>
    [RelayCommand(CanExecute = nameof(CanCheck), IncludeCancelCommand = true)]
    private async Task CheckAsync(CancellationToken cancellationToken)
    {
        ErrorMessage = null;
        Status = $"Validating the chain of trust through {DnsServer.Server ?? DnsServer.Placeholder}…";
        try
        {
            if (_settings is not null && _settings.Settings.DnssecCheckServers != CheckServers)
            {
                _settings.Settings.DnssecCheckServers = CheckServers;
                _settings.Save();
            }

            var request = new DnssecRequest { Name = Name, Type = SelectedType.Type, Server = DnsServer.Server, Timeout = Timeout, CheckServers = CheckServers };
            var result = await Task.Run(() => _check(request, cancellationToken), cancellationToken);
            Apply(result);
            if (result.Rcode >= 0)
            {
                DnsServer.Remember(request.Server);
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

    /// <summary>Shows a check's result.</summary>
    private void Apply(DnssecResult result)
    {
        _result = result;
        var what = $"{result.Name} {RrType.Name(result.Type)}";
        ResultTitle = what;
        SourceText = $"Data from {result.Source} · resolver's AD flag {(result.ResolverAuthenticated ? "set" : "not set")} (CertCheck validates on its own)";
        Zones.Clear();
        foreach (var zone in result.Chain)
        {
            Zones.Add(new DnssecZoneViewModel(zone));
        }

        Answer.Clear();
        foreach (var rrset in result.Answer)
        {
            Answer.Add(new DnssecAnswerViewModel(rrset));
        }

        if (result.Denial is { } denial)
        {
            Answer.Add(new DnssecAnswerViewModel(denial));
        }

        Servers = result.Servers is { } servers ? new DnssecServersViewModel(servers) : null;
        Findings.Clear();
        foreach (var finding in FindingViewModel.Sort(result.Findings))
        {
            Findings.Add(finding);
        }

        Verdict = MakeVerdict(result, what);
        HasResult = true;
    }

    /// <summary>
    /// Builds the verdict: a failed or indeterminate validation first, then the errors and warnings of a secure or
    /// unsigned name, then the status itself.
    /// </summary>
    private static VerdictViewModel MakeVerdict(DnssecResult result, string what)
    {
        var warnings = result.Findings.Where(f => f.Severity == Severity.Warning).ToList();
        var errors = result.Findings.Where(f => f.Severity == Severity.Error).ToList();
        var state = result.Status == DnssecStatus.Secure ? "DNSSEC secure" : "Not signed";
        return result.Status switch
        {
            DnssecStatus.Bogus => new VerdictViewModel(Severity.Error, $"DNSSEC validation fails for {what}", result.Reason),
            DnssecStatus.Indeterminate => new VerdictViewModel(Severity.Warning, $"DNSSEC couldn't be checked for {what}", result.Reason),
            _ when errors.Count > 0 => new VerdictViewModel(Severity.Error,
                $"{state}, but {(errors.Count == 1 ? "1 problem needs" : $"{errors.Count} problems need")} attention", errors[0].Title),
            _ when warnings.Count > 0 => new VerdictViewModel(Severity.Warning, $"{state}, with {VerdictViewModel.Plural(warnings.Count, "warning")}", warnings[0].Title),
            DnssecStatus.Insecure => new VerdictViewModel(Severity.Info, $"{what} isn't signed with DNSSEC", result.Reason),
            _ => new VerdictViewModel(Severity.Ok, $"{what} is DNSSEC secure", result.Reason),
        };
    }

    /// <summary>Copies the report of the result to the clipboard as text.</summary>
    [RelayCommand]
    private async Task CopyReportAsync()
    {
        if (_result is not null)
        {
            Status = await _platform.TryCopyTextAsync(DnssecReport.ToText(_result),
                "The report was copied to the clipboard.");
        }
    }
}
