using System.Collections.ObjectModel;
using System.Globalization;
using System.Net.Sockets;
using CertCheck.App.Services;
using CertCheck.Core.Analysis;
using CertCheck.Core.Dns;
using CertCheck.Core.Http;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CertCheck.App.ViewModels;

/// <summary>One request in the redirect chain diagram.</summary>
public sealed partial class RedirectHopViewModel : SeverityItem
{
    /// <summary>Initializes a new instance of the <see cref="RedirectHopViewModel"/> class.</summary>
    /// <param name="hop">The request, its response and its findings.</param>
    public RedirectHopViewModel(RedirectHop hop)
    {
        Hop = hop;
        var response = hop.Response;
        var statusSeverity = response switch
        {
            null => Severity.Error,
            { StatusCode: >= 400 } => Severity.Error,
            { IsRedirect: true } when hop.NextUrl is null => Severity.Error,
            { StatusCode: >= 300 } when !response.IsRedirect => Severity.Warning,
            _ => Severity.Ok,
        };
        Severity = hop.Findings.Select(f => f.Severity).Append(statusSeverity).Max();
        StatusSeverity = new StatusBadge(statusSeverity, response is null ? "Failed" : $"{response.StatusCode} {response.ReasonPhrase}".TrimEnd());

        var scheme = hop.Url.Scheme.ToUpperInvariant();
        RoleLabel = hop.NextUrl is not null ? $"REQUEST {hop.Number} · {scheme} · REDIRECT"
            : response is null ? $"REQUEST {hop.Number} · {scheme}"
            : $"REQUEST {hop.Number} · {scheme} · FINAL";

        var port = hop.Url.Port.ToString(CultureInfo.InvariantCulture);
        var address = hop.RemoteAddress is null ? null
            : hop.RemoteAddress.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{hop.RemoteAddress}]:{port}" : $"{hop.RemoteAddress}:{port}";
        ConnectionText = address is null
            ? hop.UsedConnectTo ? "DNS bypassed (connect to)" : null
            : $"Connected to {address}{(hop.UsedConnectTo ? " · DNS bypassed" : string.Empty)}" +
              (response is null ? string.Empty : $" · {DnsLookup.Milliseconds(response.Elapsed)}");

        if (hop.Tls is { } tls)
        {
            TlsText = $"{tls.Protocol} · {tls.Cipher}";
            if (tls.Analysis?.EndEntity is { } leaf)
            {
                CertificateText = $"{leaf.DisplayName} · {ChainItemViewModel.DescribeValidity(leaf, DateTimeOffset.UtcNow)} · issued by {leaf.IssuerDisplayName}";
            }
        }

        Findings = hop.Findings.Where(f => f.Severity >= Severity.Warning).Select(f => new FindingViewModel(f)).ToList();
        Headers = response?.Headers.Select(h => new DetailRow(h.Key, h.Value, false)).ToList() ?? [];
    }

    /// <summary>Gets the request, its response and its findings.</summary>
    public RedirectHop Hop { get; }

    /// <summary>
    /// Gets the card's severity: the worst of the hop's findings and its status (Error for a failed request, a 4xx or
    /// 5xx status or a redirect that can't be followed; Warning for any other 3xx status that isn't a redirect).
    /// </summary>
    public override Severity Severity { get; }

    /// <summary>
    /// Gets the HTTP status badge, colored by the status alone (the card may be red for a certificate problem while the
    /// status is fine).
    /// </summary>
    public StatusBadge StatusSeverity { get; }

    /// <summary>Gets the label above the URL, e.g. "REQUEST 1 · HTTP · REDIRECT".</summary>
    public string RoleLabel { get; }

    /// <summary>Gets the URL requested.</summary>
    public string Url => Hop.Url.ToString();

    /// <summary>
    /// Gets the connection line, e.g. "Connected to 192.0.2.1:443 · 85 ms", noting when DNS was bypassed; null when no
    /// address was connected to and DNS wasn't bypassed.
    /// </summary>
    public string? ConnectionText { get; }

    /// <summary>Gets the Location header of the response, or null.</summary>
    public string? Location => Hop.Location;

    /// <summary>Gets a value indicating whether the response has a Location header.</summary>
    public bool HasLocation => Location is not null;

    /// <summary>Gets why the request failed, or null.</summary>
    public string? Error => Hop.Error;

    /// <summary>Gets a value indicating whether the request failed.</summary>
    public bool HasError => Error is not null;

    /// <summary>Gets the TLS protocol and cipher, or null when there was no TLS session.</summary>
    public string? TlsText { get; }

    /// <summary>Gets the server certificate's name, validity and issuer, or null when there is none.</summary>
    public string? CertificateText { get; }

    /// <summary>Gets a value indicating whether there is a TLS line.</summary>
    public bool HasTls => TlsText is not null;

    /// <summary>Gets a value indicating whether there is a certificate line.</summary>
    public bool HasCertificate => CertificateText is not null;

    /// <summary>Gets the hop's warnings and errors.</summary>
    public IReadOnlyList<FindingViewModel> Findings { get; }

    /// <summary>Gets a value indicating whether the hop has warnings or errors.</summary>
    public bool HasFindings => Findings.Count > 0;

    /// <summary>Gets the response headers.</summary>
    public IReadOnlyList<DetailRow> Headers { get; }

    /// <summary>Gets a value indicating whether there are response headers.</summary>
    public bool HasHeaders => Headers.Count > 0;

    /// <summary>Gets a value indicating whether the request used HTTPS, so its server can be scanned.</summary>
    public bool IsHttps => Hop.Url.Scheme == "https";

    /// <summary>
    /// Gets or sets a value indicating whether the connector to the next request is drawn below this card.
    /// </summary>
    [ObservableProperty]
    private bool _showConnector;

    /// <summary>Gets or sets a value indicating whether the response headers are expanded.</summary>
    [ObservableProperty]
    private bool _isExpanded;
}

/// <summary>A small severity-colored label (e.g. an HTTP status).</summary>
/// <param name="severity">The label's severity.</param>
/// <param name="text">The label's text.</param>
public sealed class StatusBadge(Severity severity, string text) : SeverityItem
{
    /// <inheritdoc />
    public override Severity Severity { get; } = severity;
    /// <summary>Gets the label's text.</summary>
    public string Text { get; } = text;
}

/// <summary>
/// "Redirect Check": follows a URL's redirects and checks status codes, HTTPS and certificates at each step.
/// </summary>
public sealed partial class RedirectCheckViewModel : ViewModelBase
{
    private readonly IPlatformServices _platform;
    private readonly Func<ITrustStore> _trustStore;
    private readonly DnsResolverFactory _resolverFactory;
    private RedirectCheckResult? _result;

    /// <summary>Initializes a new instance of the <see cref="RedirectCheckViewModel"/> class.</summary>
    /// <param name="platform">The platform services, for the clipboard.</param>
    /// <param name="history">The recently used DNS servers, shared by every DNS page.</param>
    /// <param name="trustStore">Returns the trust store the HTTPS certificates are checked against.</param>
    /// <param name="resolverFactory">Creates the DNS resolvers (default: CertCheck's own DNS client).</param>
    public RedirectCheckViewModel(IPlatformServices platform, DnsServerHistory history, Func<ITrustStore> trustStore, DnsResolverFactory? resolverFactory = null)
    {
        _platform = platform;
        _trustStore = trustStore;
        _resolverFactory = resolverFactory ?? DnsClientResolver.CreateAsync;
        DnsServer = new DnsServerChoice(history);
    }

    /// <summary>Gets or sets the time limit for each request's connection and each send and receive.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Gets or sets the action, invoked with (scan target, SNI name or null), that opens a server on the Scan Website
    /// page; set by the main window.
    /// </summary>
    public Action<string, string?>? ScanHandler { get; set; }

    /// <summary>Gets the DNS server box.</summary>
    public DnsServerChoice DnsServer { get; }

    /// <summary>Gets or sets the URL to check.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(CheckCommand))]
    private string _url = string.Empty;

    /// <summary>
    /// Gets or sets the IP address or host name to connect to for the URL's host instead of its DNS records (e.g. a new
    /// server before DNS is changed), or empty.
    /// </summary>
    [ObservableProperty] private string _connectTo = string.Empty;
    /// <summary>Gets or sets where the redirects should end, or empty.</summary>
    [ObservableProperty] private string _expectedUrl = string.Empty;
    /// <summary>Gets or sets the error shown when the check fails, or null.</summary>
    [ObservableProperty] private string? _errorMessage;
    /// <summary>Gets or sets the progress or status line, or null.</summary>
    [ObservableProperty] private string? _status;
    /// <summary>Gets or sets a value indicating whether a result is shown.</summary>
    [ObservableProperty] private bool _hasResult;
    /// <summary>Gets or sets the verdict of the result shown.</summary>
    [ObservableProperty] private VerdictViewModel? _verdict;

    /// <summary>Gets the requests of the redirect chain, in order.</summary>
    public ObservableCollection<RedirectHopViewModel> Hops { get; } = [];
    /// <summary>
    /// Gets the summary rows: the requested and final URLs, the final status, the redirects and the total time.
    /// </summary>
    public ObservableCollection<DetailRow> SummaryRows { get; } = [];
    /// <summary>Gets all the findings of the result, in display order.</summary>
    public ObservableCollection<FindingViewModel> Findings { get; } = [];

    /// <summary>Returns whether a URL is entered.</summary>
    private bool CanCheck() => !string.IsNullOrWhiteSpace(Url);

    /// <summary>Follows the URL's redirects, checking each request, and shows the result.</summary>
    [RelayCommand(CanExecute = nameof(CanCheck), IncludeCancelCommand = true)]
    private async Task CheckAsync(CancellationToken cancellationToken)
    {
        ErrorMessage = null;
        Status = string.IsNullOrWhiteSpace(ConnectTo) ? "Following redirects…" : $"Following redirects (connecting to {ConnectTo.Trim()})…";
        try
        {
            // The page can be edited while the check runs: it uses what was entered when it started.
            var options = DnsServer.Options();
            var request = new RedirectCheckRequest
            {
                Url = Url,
                ConnectTo = string.IsNullOrWhiteSpace(ConnectTo) ? null : ConnectTo,
                ExpectedUrl = string.IsNullOrWhiteSpace(ExpectedUrl) ? null : ExpectedUrl,
                Timeout = Timeout,
            };
            var resolver = new AnswerWatchingResolver(await _resolverFactory(options, cancellationToken));
            var result = await Task.Run(() => new RedirectChecker(resolver, _trustStore()).CheckAsync(request, cancellationToken), cancellationToken);
            Apply(result);
            // The server is remembered only when it answered, as on the other DNS pages: failed lookups end up in the
            // hops, and Connect to or an IP address in the URL needs no DNS at all.
            if (resolver.Answered)
            {
                DnsServer.Remember(options.Server);
            }

            Status = null;
        }
        catch (OperationCanceledException)
        {
            Status = "Check cancelled.";
        }
        catch (Exception ex) when (ex is RedirectCheckException or DnsInputException)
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
    private void Apply(RedirectCheckResult result)
    {
        _result = result;
        Hops.Clear();
        foreach (var hop in result.Hops)
        {
            Hops.Add(new RedirectHopViewModel(hop));
        }

        for (var i = 0; i < Hops.Count; i++)
        {
            Hops[i].ShowConnector = i < Hops.Count - 1;
        }

        SummaryRows.Clear();
        SummaryRows.Add(new DetailRow("Requested", result.RequestedUrl.ToString(), true));
        SummaryRows.Add(new DetailRow("Final URL", result.FinalUrl.ToString(), true));
        SummaryRows.Add(new DetailRow("Final status", result.FinalStatus is { } status ? $"{status} {result.Hops[^1].Response?.ReasonPhrase}".TrimEnd() : "No response"));
        SummaryRows.Add(new DetailRow("Redirects", result.RedirectCount.ToString(CultureInfo.InvariantCulture)));
        var total = TimeSpan.FromTicks(result.Hops.Sum(h => h.Response?.Elapsed.Ticks ?? 0));
        SummaryRows.Add(new DetailRow("Total time", DnsLookup.Milliseconds(total)));
        if (result.ConnectTo is not null)
        {
            SummaryRows.Add(new DetailRow("Connect to", $"{result.ConnectTo} ({string.Join(", ", result.ConnectToAddresses)})"));
        }

        if (result.ExpectedUrl is not null)
        {
            SummaryRows.Add(new DetailRow("Expected", result.ExpectedUrl, true));
        }

        var all = result.AllFindings.ToList();
        Findings.Clear();
        foreach (var finding in FindingViewModel.Sort(all))
        {
            Findings.Add(finding);
        }

        Verdict = VerdictViewModel.FromFindings(all,
            result.RedirectCount == 0 ? $"{result.FinalUrl.Host} answers correctly" : "The redirect is set up correctly",
            result.RedirectCount == 0
                ? $"{result.FinalUrl} answered {result.FinalStatus} without redirecting."
                : $"{result.RequestedUrl} → {result.FinalUrl} in {VerdictViewModel.Plural(result.RedirectCount, "redirect")}, with valid HTTPS and a working final page.");
        HasResult = true;
    }

    /// <summary>Copies the report of the result to the clipboard as text.</summary>
    [RelayCommand]
    private async Task CopyReportAsync()
    {
        if (_result is not null)
        {
            Status = await _platform.TryCopyTextAsync(RedirectChecker.ToText(_result),
                "The report was copied to the clipboard.");
        }
    }

    /// <summary>Opens an HTTPS hop's server on the Scan Website page (by IP with SNI when DNS was bypassed).</summary>
    [RelayCommand]
    private void ScanHop(RedirectHopViewModel? hop)
    {
        if (hop is null || !hop.IsHttps)
        {
            return;
        }

        var url = hop.Hop.Url;
        var host = HttpProbe.HostOf(url);
        var port = url.IsDefaultPort ? string.Empty : ":" + url.Port.ToString(CultureInfo.InvariantCulture);
        // A connection that failed has no remote address: the server is still the one DNS was bypassed for.
        if (hop.Hop.UsedConnectTo && (hop.Hop.RemoteAddress ?? _result?.ConnectToAddresses.FirstOrDefault()) is { } address)
        {
            var ip = address.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{address}]" : address.ToString();
            ScanHandler?.Invoke(ip + (port.Length == 0 ? ":443" : port), host);
        }
        else
        {
            ScanHandler?.Invoke(host + port, null);
        }
    }

    /// <summary>Passes queries on to a resolver and notes whether its server answered any of them.</summary>
    /// <param name="inner">The resolver the queries are passed on to.</param>
    private sealed class AnswerWatchingResolver(IDnsResolver inner) : IDnsResolver
    {
        /// <summary>
        /// 1 once the server has answered; an int so it can be read and written with <see cref="Volatile"/>.
        /// </summary>
        private int _answered;

        /// <summary>Gets a value indicating whether the server has answered a query (with any response code).</summary>
        public bool Answered => Volatile.Read(ref _answered) != 0;

        /// <inheritdoc />
        public string ServerDescription => inner.ServerDescription;

        /// <inheritdoc />
        public async Task<DnsResponse> QueryAsync(string name, DnsRecordType type, CancellationToken cancellationToken = default)
        {
            var response = await inner.QueryAsync(name, type, cancellationToken).ConfigureAwait(false);
            if (response.Responded)
            {
                Volatile.Write(ref _answered, 1);
            }

            return response;
        }
    }
}
