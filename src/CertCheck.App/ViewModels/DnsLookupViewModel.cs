using System.Collections.ObjectModel;
using CertCheck.App.Services;
using CertCheck.Core.Analysis;
using CertCheck.Core.Dns;
using CertCheck.Core.Dns.Dnssec;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CertCheck.App.ViewModels;

/// <summary>A choice in the record type list; "Common records" queries several types.</summary>
/// <param name="Title">The text shown in the list.</param>
/// <param name="Types">The record types the choice queries.</param>
public sealed record RecordTypeOption(string Title, IReadOnlyList<DnsRecordType> Types)
{
    /// <inheritdoc />
    public override string ToString() => Title;
}

/// <summary>One record of a response, as a table row.</summary>
/// <param name="Name">The owner name.</param>
/// <param name="Ttl">The time to live in seconds.</param>
/// <param name="Type">The name of the record type.</param>
/// <param name="Data">The record data as text.</param>
public sealed record DnsRecordRowViewModel(string Name, string Ttl, string Type, string Data);

/// <summary>A titled group of records (Answer, Authority or Additional).</summary>
/// <param name="Title">The section's title.</param>
/// <param name="Rows">The records of the section.</param>
public sealed record DnsRecordSectionViewModel(string Title, IReadOnlyList<DnsRecordRowViewModel> Rows);

/// <summary>One query and its response, as a card on the DNS Lookup page.</summary>
public sealed class DnsResponseViewModel : SeverityItem
{
    /// <summary>Initializes a new instance of the <see cref="DnsResponseViewModel"/> class.</summary>
    /// <param name="response">The response.</param>
    /// <param name="serverLabel">
    /// The comparison server, for its responses; null for the responses of the chosen server.
    /// </param>
    /// <param name="dnssec">
    /// CertCheck's own DNSSEC validation of the name and type, or null when it wasn't validated.
    /// </param>
    public DnsResponseViewModel(DnsResponse response, string? serverLabel = null, DnssecResult? dnssec = null)
    {
        Response = response;
        ServerLabel = serverLabel;
        Dnssec = dnssec;
        Severity = response.Status switch
        {
            DnsResponseStatus.NoError when response.Answers.Count > 0 => Severity.Ok,
            DnsResponseStatus.NoError => Severity.Info,
            DnsResponseStatus.NameError => Severity.Warning,
            _ => Severity.Error,
        };

        Sections =
        [
            .. Section("Answer", response.Answers),
            .. Section("Authority", response.Authority),
            .. Section("Additional", response.Additional),
        ];
        EmptyText = response.Responded
            ? response.Status == DnsResponseStatus.NoError ? $"No {DnsNames.TypeName(response.QueryType)} records." : response.Describe()
            : response.Error ?? "No response.";
    }

    /// <summary>Gets the response.</summary>
    public DnsResponse Response { get; }

    /// <summary>
    /// Gets the card's severity: OK when there are answers, Info for an empty NOERROR response, Warning for NXDOMAIN,
    /// and Error for any other response code or no response.
    /// </summary>
    public override Severity Severity { get; }

    /// <summary>Gets the name of the queried record type.</summary>
    public string Title => DnsNames.TypeName(Response.QueryType);

    /// <summary>Gets the comparison server, for its responses; null for the responses of the chosen server.</summary>
    public string? ServerLabel { get; }

    /// <summary>Gets a value indicating whether the response is from the comparison server.</summary>
    public bool HasServerLabel => ServerLabel is not null;

    /// <summary>Gets the response code or failure as text, e.g. <c>NOERROR</c> or <c>timed out</c>.</summary>
    public string StatusText => Response.StatusText;

    /// <summary>
    /// Gets CertCheck's own DNSSEC validation of the name and type, or null when it wasn't validated.
    /// </summary>
    public DnssecResult? Dnssec { get; }

    /// <summary>Gets a value indicating whether the name and type were validated with DNSSEC.</summary>
    public bool HasDnssec => Dnssec is not null;

    /// <summary>
    /// Gets the DNSSEC line, "DNSSEC: secure (validated by CertCheck from the root)" or the status and its reason;
    /// empty when it wasn't validated.
    /// </summary>
    public string DnssecText => Dnssec is not { } result ? string.Empty : result.Status switch
    {
        DnssecStatus.Secure => "DNSSEC: secure (validated by CertCheck from the root)",
        DnssecStatus.Insecure => "DNSSEC: not signed",
        DnssecStatus.Bogus => $"DNSSEC: validation fails · {DnssecReport.Sentence(result.Reason)}",
        _ => $"DNSSEC: not checked · {DnssecReport.Sentence(result.Reason)}",
    };

    /// <summary>Gets the severity of the DNSSEC line.</summary>
    public Severity DnssecSeverity => Dnssec is null ? Severity.Info : ViewModels.DnssecSeverity.Of(Dnssec.Status);

    /// <summary>Gets a value indicating whether the DNSSEC line's severity is OK.</summary>
    public bool DnssecIsOk => DnssecSeverity == Severity.Ok;
    /// <summary>Gets a value indicating whether the DNSSEC line's severity is Info.</summary>
    public bool DnssecIsInfo => DnssecSeverity == Severity.Info;
    /// <summary>Gets a value indicating whether the DNSSEC line's severity is Warning.</summary>
    public bool DnssecIsWarning => DnssecSeverity == Severity.Warning;
    /// <summary>Gets a value indicating whether the DNSSEC line's severity is Error.</summary>
    public bool DnssecIsError => DnssecSeverity == Severity.Error;

    /// <summary>
    /// Gets the server, time and flags line, e.g. "8.8.8.8:53 · 23 ms · flags: qr rd ra"; without the flags when the
    /// server didn't respond.
    /// </summary>
    public string MetaText => Response.Responded
        ? $"{Response.Server} · {DnsLookup.Milliseconds(Response.Elapsed)} · {DnsLookup.FlagsText(Response)}"
        : $"{Response.Server} · {DnsLookup.Milliseconds(Response.Elapsed)}";

    /// <summary>Gets the sections of the response that have records.</summary>
    public IReadOnlyList<DnsRecordSectionViewModel> Sections { get; }

    /// <summary>Gets a value indicating whether the response has any records.</summary>
    public bool HasRecords => Sections.Count > 0;

    /// <summary>
    /// Gets the text shown when there are no answers: "No MX records." for an empty NOERROR response, otherwise the
    /// response code or why there was no response.
    /// </summary>
    public string EmptyText { get; }

    /// <summary>
    /// Gets a value indicating whether <see cref="EmptyText"/> is shown, which it is when there are no answers.
    /// </summary>
    public bool ShowEmptyText => Sections.Count == 0 || Response.Answers.Count == 0;

    /// <summary>Returns a section of the records, or none when there are no records.</summary>
    private static IEnumerable<DnsRecordSectionViewModel> Section(string title, IReadOnlyList<DnsRecord> records)
    {
        if (records.Count > 0)
        {
            yield return new DnsRecordSectionViewModel(title, records.Select(r =>
                new DnsRecordRowViewModel(r.Name, r.Ttl.ToString(System.Globalization.CultureInfo.InvariantCulture), r.TypeName, r.Data)).ToList());
        }
    }
}

/// <summary>
/// "DNS Lookup": queries any record type with CertCheck's own DNS client, optionally against a chosen server.
/// </summary>
public sealed partial class DnsLookupViewModel : ViewModelBase
{
    private readonly IPlatformServices _platform;
    private readonly DnsResolverFactory _resolverFactory;
    private readonly Func<DnssecRequest, CancellationToken, Task<DnssecResult>> _dnssecCheck;
    private DnsLookupResult? _result;

    /// <summary>Initializes a new instance of the <see cref="DnsLookupViewModel"/> class.</summary>
    /// <param name="platform">The platform services, for the clipboard.</param>
    /// <param name="history">The recently used DNS servers, shared by every DNS page.</param>
    /// <param name="resolverFactory">Creates the DNS resolvers (default: CertCheck's own DNS client).</param>
    /// <param name="dnssecCheck">
    /// Validates DNSSEC when the DNSSEC option is ticked (default: CertCheck's own validator).
    /// </param>
    public DnsLookupViewModel(IPlatformServices platform, DnsServerHistory history, DnsResolverFactory? resolverFactory = null,
        Func<DnssecRequest, CancellationToken, Task<DnssecResult>>? dnssecCheck = null)
    {
        _platform = platform;
        _resolverFactory = resolverFactory ?? DnsClientResolver.CreateAsync;
        _dnssecCheck = dnssecCheck ?? new DnssecChecker().CheckAsync;
        DnsServer = new DnsServerChoice(history);
        TypeOptions =
        [
            new RecordTypeOption("Common records", DnsLookup.CommonTypes),
            .. new[]
            {
                DnsRecordType.A, DnsRecordType.AAAA, DnsRecordType.CNAME, DnsRecordType.MX, DnsRecordType.TXT, DnsRecordType.NS,
                DnsRecordType.SOA, DnsRecordType.SRV, DnsRecordType.CAA, DnsRecordType.PTR, DnsRecordType.DS, DnsRecordType.DNSKEY,
                DnsRecordType.TLSA,
            }.Select(t => new RecordTypeOption(t.ToString(), [t])),
        ];
        _selectedType = TypeOptions[0];
    }

    /// <summary>Gets or sets the timeout of each DNS query, also used for the DNSSEC validation.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>Gets the DNS server box.</summary>
    public DnsServerChoice DnsServer { get; }

    /// <summary>Gets the choices of the record type list: "Common records", then each type on its own.</summary>
    public IReadOnlyList<RecordTypeOption> TypeOptions { get; }

    /// <summary>Gets or sets the name to look up; an IP address is looked up in reverse (PTR).</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(LookupCommand))]
    private string _name = string.Empty;

    /// <summary>Gets or sets the chosen record type option.</summary>
    [ObservableProperty] private RecordTypeOption _selectedType;
    /// <summary>Gets or sets a value indicating whether queries are sent over TCP only.</summary>
    [ObservableProperty] private bool _useTcp;
    /// <summary>
    /// Gets or sets a value indicating whether queries ask for recursion; off to query an authoritative server.
    /// </summary>
    [ObservableProperty] private bool _recursion = true;
    /// <summary>
    /// Gets or sets a value indicating whether queries ask for DNSSEC records and CertCheck validates the answers.
    /// </summary>
    [ObservableProperty] private bool _requestDnsSec;
    /// <summary>
    /// Gets or sets a value indicating whether the system resolver is also asked, when a server is entered.
    /// </summary>
    [ObservableProperty] private bool _compareWithSystem;
    /// <summary>Gets or sets the error shown when the lookup fails, or null.</summary>
    [ObservableProperty] private string? _errorMessage;
    /// <summary>Gets or sets the progress or status line, or null.</summary>
    [ObservableProperty] private string? _status;
    /// <summary>Gets or sets a value indicating whether a result is shown.</summary>
    [ObservableProperty] private bool _hasResult;
    /// <summary>Gets or sets the verdict of the result shown.</summary>
    [ObservableProperty] private VerdictViewModel? _verdict;
    /// <summary>
    /// Gets or sets the title of the result: the name queried, after the IP address entered for a reverse lookup.
    /// </summary>
    [ObservableProperty] private string? _resultTitle;

    /// <summary>
    /// Gets or sets the action that opens the DNSSEC page for a name and type; set by the main window.
    /// </summary>
    public Action<string, int>? OpenDnssecHandler { get; set; }

    /// <summary>Gets the response cards: the chosen server's, then the comparison server's.</summary>
    public ObservableCollection<DnsResponseViewModel> Responses { get; } = [];
    /// <summary>Gets the findings of the result, in display order.</summary>
    public ObservableCollection<FindingViewModel> Findings { get; } = [];

    /// <summary>Returns whether a name is entered.</summary>
    private bool CanLookup() => !string.IsNullOrWhiteSpace(Name);

    /// <summary>
    /// Looks up the name with the chosen options, validates the answers with DNSSEC when asked, and shows the result.
    /// </summary>
    [RelayCommand(CanExecute = nameof(CanLookup), IncludeCancelCommand = true)]
    private async Task LookupAsync(CancellationToken cancellationToken)
    {
        ErrorMessage = null;
        Status = $"Querying {(DnsServer.Server ?? DnsServer.Placeholder)}…";
        try
        {
            // The page can be edited while the lookup runs: it uses what was entered when it started.
            var options = DnsServer.Options(new DnsResolverOptions { Timeout = Timeout, UseTcpOnly = UseTcp, Recursion = Recursion, RequestDnsSec = RequestDnsSec });
            var request = new DnsLookupRequest { Name = Name, Types = SelectedType.Types };
            var compare = CompareWithSystem && DnsServer.IsCustom;
            var resolver = await _resolverFactory(options, cancellationToken);
            var comparison = compare ? await _resolverFactory(options with { Server = null }, cancellationToken) : null;
            var result = await Task.Run(() => DnsLookup.RunAsync(resolver, request, comparison, options.Recursion, cancellationToken), cancellationToken);
            var dnssec = new Dictionary<DnsRecordType, DnssecResult>();
            // An authoritative server (recursion off) can't answer for the root and the parent zones, so there is no
            // chain of trust to validate through it.
            if (options.RequestDnsSec && options.Recursion && result.AnyResponse)
            {
                Status = "Validating DNSSEC…";
                var checks = result.Responses.Where(r => r.Responded).Select(r => r.QueryType).Distinct()
                    .Select(async type => (type, await _dnssecCheck(new DnssecRequest
                    {
                        Name = result.QueryName, Type = (int)type, Server = options.Server, Timeout = options.Timeout, FallBackToAuthoritative = false,
                    }, cancellationToken)));
                foreach (var (type, check) in await Task.Run(() => Task.WhenAll(checks), cancellationToken))
                {
                    dnssec[type] = check;
                }
            }

            Apply(result, dnssec);
            if (result.AnyResponse)
            {
                DnsServer.Remember(options.Server);
            }

            Status = null;
        }
        catch (OperationCanceledException)
        {
            Status = "Lookup cancelled.";
        }
        catch (DnsInputException ex)
        {
            ErrorMessage = ex.Message;
            Status = null;
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Lookup failed: {ex.Message}";
            Status = null;
        }
    }

    /// <summary>Shows a lookup result with the DNSSEC validation of each queried type.</summary>
    private void Apply(DnsLookupResult result, Dictionary<DnsRecordType, DnssecResult> dnssec)
    {
        var title = result.ReverseOf is null ? result.QueryName : $"{result.ReverseOf} ({result.QueryName})";
        ResultTitle = title;
        Responses.Clear();
        foreach (var response in result.Responses)
        {
            Responses.Add(new DnsResponseViewModel(response, dnssec: dnssec.GetValueOrDefault(response.QueryType)));
        }

        foreach (var response in result.ComparisonResponses)
        {
            Responses.Add(new DnsResponseViewModel(response, result.ComparisonServer));
        }

        var findings = result.Findings.Concat(DnssecFindings(dnssec.Values.ToList())).ToList();
        _result = result with { Findings = findings }; // The copied text includes the DNSSEC validation too.
        Findings.Clear();
        foreach (var finding in FindingViewModel.Sort(findings))
        {
            Findings.Add(finding);
        }

        var problems = findings.Where(f => f.Severity >= Severity.Warning).OrderByDescending(f => f.Severity).ToList();
        var records = result.Responses.Sum(r => r.Answers.Count(a => a.Type == r.QueryType || r.QueryType == DnsRecordType.ANY));
        Verdict = problems.Count > 0
            ? new VerdictViewModel(problems[0].Severity, problems[0].Title,
                problems.Count > 1 ? $"plus {VerdictViewModel.Plural(problems.Count - 1, "more finding")} below" : problems[0].Detail.Split('\n')[0])
            : new VerdictViewModel(Severity.Ok, title,
                $"{VerdictViewModel.Plural(records, "record")} from {result.Server}{(findings.Any(f => f.Code == FindingCode.DnsAnswersMatch) ? $", same answers as {result.ComparisonServer}" : string.Empty)}.");
        HasResult = true;
    }

    /// <summary>
    /// Returns the DNSSEC findings of a lookup: the status finding of each answer that fails validation or couldn't be
    /// checked (the DNSSEC page has the detail); otherwise one finding, "secure" when every answer is secure, else "not
    /// signed" naming the unsigned types.
    /// </summary>
    private static IEnumerable<Finding> DnssecFindings(List<DnssecResult> results)
    {
        if (results.Count == 0)
        {
            yield break;
        }

        var problems = results.Where(r => r.Status is DnssecStatus.Bogus or DnssecStatus.Indeterminate).ToList();
        foreach (var problem in problems)
        {
            yield return problem.Findings[0];
        }

        if (problems.Count > 0)
        {
            yield break;
        }

        var types = string.Join(", ", results.Select(r => RrType.Name(r.Type)));
        yield return results.All(r => r.Status == DnssecStatus.Secure)
            ? new Finding(Severity.Ok, FindingCode.DnssecSecure, "DNSSEC: secure",
                $"CertCheck validated {types} itself, from the root trust anchor (the server's AD flag only says what the server thinks). Open the DNSSEC page for the chain of trust.")
            : new Finding(Severity.Info, FindingCode.DnssecInsecure, "DNSSEC: not signed",
                $"{string.Join(", ", results.Where(r => r.Status == DnssecStatus.Insecure).Select(r => RrType.Name(r.Type)))}: {DnssecReport.Sentence(results.First(r => r.Status == DnssecStatus.Insecure).Reason)}");
    }

    /// <summary>
    /// Opens the name on the DNSSEC page with the type the lookup queried (PTR for a reverse lookup), whatever the type
    /// list shows now; A when it queried several types.
    /// </summary>
    [RelayCommand]
    private void OpenDnssec()
    {
        if (_result is not null)
        {
            var types = _result.Responses.Select(r => r.QueryType).Distinct().ToList();
            var type = _result.ReverseOf is not null ? RrType.PTR : types.Count == 1 ? (int)types[0] : RrType.A;
            OpenDnssecHandler?.Invoke(_result.QueryName, type);
        }
    }

    /// <summary>Copies the result to the clipboard as dig-style text.</summary>
    [RelayCommand]
    private async Task CopyResultsAsync()
    {
        if (_result is not null)
        {
            Status = await _platform.TryCopyTextAsync(DnsLookup.ToText(_result),
                "The results were copied to the clipboard (dig-style text).");
        }
    }
}
