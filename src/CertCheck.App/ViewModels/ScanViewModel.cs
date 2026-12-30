using System.Collections.ObjectModel;
using System.Globalization;
using CertCheck.App.Services;
using CertCheck.Core.Analysis;
using CertCheck.Core.Certificates;
using CertCheck.Core.Dns;
using CertCheck.Core.Dns.Dnssec;
using CertCheck.Core.Pfx;
using CertCheck.Core.Revocation;
using CertCheck.Core.Tls;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CertCheck.App.ViewModels;

/// <summary>One TLS protocol version on Scan Website, and whether the server enables it.</summary>
/// <param name="support">The test of the protocol version.</param>
public sealed class ProtocolViewModel(ProtocolSupport support) : SeverityItem
{
    /// <summary>Gets the protocol version's name, e.g. "TLS 1.2".</summary>
    public string Name => support.Name;

    /// <summary>Gets "Enabled", "Disabled" or "Not tested".</summary>
    public string StateText => support.State switch
    {
        ProtocolState.Supported => "Enabled",
        ProtocolState.NotSupported => "Disabled",
        _ => "Not tested",
    };

    /// <summary>
    /// Gets the cipher negotiated when the version is enabled, or why it wasn't tested; otherwise null.
    /// </summary>
    public string? Note => support.Note;

    /// <summary>
    /// Gets the row's severity: Warning when TLS 1.0 or 1.1 is enabled or TLS 1.2 is disabled; OK for any other enabled
    /// version and for disabled TLS 1.0 and 1.1; otherwise Info.
    /// </summary>
    public override Severity Severity => (support.Name, support.State) switch
    {
        ("TLS 1.0" or "TLS 1.1", ProtocolState.Supported) => Severity.Warning,
        ("TLS 1.0" or "TLS 1.1", ProtocolState.NotSupported) => Severity.Ok,
        (_, ProtocolState.Supported) => Severity.Ok,
        ("TLS 1.2", ProtocolState.NotSupported) => Severity.Warning,
        _ => Severity.Info,
    };
}

/// <summary>
/// One CAA record set on Scan Website: where it was found, its records, the names it covers and what it means.
/// </summary>
/// <param name="set">The CAA record set and what it means for the issuing CA.</param>
public sealed class CaaSetViewModel(CaaRelevantSet set) : SeverityItem
{
    /// <summary>Gets the record set.</summary>
    public CaaRelevantSet Set { get; } = set;
    /// <inheritdoc />
    public override Severity Severity => Set.Severity;

    /// <summary>
    /// Gets where the records were found: "example.com", or "www.example.com → cdn.provider.net" when they were found
    /// through an alias.
    /// </summary>
    public string Owner => Set.ViaCname is null ? Set.Owner : $"{Set.Owner} → {Set.ViaCname}";

    /// <summary>
    /// Gets the line naming the certificate's names the set applies to, e.g. "For example.com, www.example.com".
    /// </summary>
    public string NamesText => $"For {string.Join(", ", Set.Names)}";
    /// <summary>Gets the records in zone-file form, e.g. <c>0 issue "letsencrypt.org"</c>.</summary>
    public IReadOnlyList<string> Records { get; } = set.RecordTexts.ToList();
    /// <summary>
    /// Gets the line shown instead of the records: why the lookup failed or "No CAA records"; empty otherwise.
    /// </summary>
    public string RecordsText => Set.LookupFailure is { } failure ? $"Lookup failed: {failure}" : Records.Count == 0 ? "No CAA records" : string.Empty;
    /// <summary>Gets a value indicating whether the set has records.</summary>
    public bool HasRecords => Records.Count > 0;
    /// <summary>Gets a value indicating whether a line is shown instead of the records.</summary>
    public bool HasRecordsText => RecordsText.Length > 0;
    /// <summary>Gets the set's findings, in display order.</summary>
    public IReadOnlyList<FindingViewModel> Findings { get; } = FindingViewModel.Sort(set.Findings).ToList();
}

/// <summary>"Scan Website": connects to a server and checks what it sends.</summary>
public sealed partial class ScanViewModel : ViewModelBase
{
    /// <summary>The CAA status line when the check was cancelled.</summary>
    private const string CaaCancelled = "CAA check cancelled.";
    /// <summary>The label of the DNSSEC row of the connection details.</summary>
    private const string DnssecLabel = "DNSSEC";
    /// <summary>The DNSSEC row's value while the check runs.</summary>
    private const string DnssecChecking = "Checking…";
    /// <summary>The DNSSEC row's value when the check was cancelled.</summary>
    private const string DnssecCancelled = "Check cancelled";

    private readonly IPlatformServices _platform;
    private readonly ISettingsStore _settings;
    private readonly Func<ITrustStore> _trustStore;
    private readonly IAiaDownloader _downloader;
    private readonly IRevocationTransport _revocationTransport;
    private TlsScanResult? _result;
    /// <summary>The CAA report of the result shown, once checked.</summary>
    private CaaReport? _caa;
    /// <summary>The DNSSEC validation of the host name of the result shown, once checked.</summary>
    private DnssecResult? _dnssec;

    /// <summary>Cancels the checks that follow a scan (CAA, DNSSEC) when another result is shown.</summary>
    private CancellationTokenSource? _followUpCancel;

    /// <summary>
    /// Changes when a Scan List row or another target replaces what the page shows (<see cref="ShowResult"/>,
    /// <see cref="ScanTargetAsync"/>): a scan or a download of missing certificates started before then ignores its
    /// outcome.
    /// </summary>
    private int _version;

    /// <summary>
    /// Initializes a new instance of the <see cref="ScanViewModel"/> class with the options and recent targets last
    /// used.
    /// </summary>
    /// <param name="platform">The platform services, for the clipboard.</param>
    /// <param name="settings">The settings, which keep the recent targets and the scan options.</param>
    /// <param name="trustStore">Returns the trust store the certificates are checked against.</param>
    /// <param name="downloader">Downloads missing intermediate certificates from their AIA addresses.</param>
    /// <param name="revocationTransport">Network access for OCSP and CRL checks.</param>
    public ScanViewModel(IPlatformServices platform, ISettingsStore settings, Func<ITrustStore> trustStore, IAiaDownloader downloader,
        IRevocationTransport revocationTransport)
    {
        _platform = platform;
        _settings = settings;
        _trustStore = trustStore;
        _downloader = downloader;
        _revocationTransport = revocationTransport;
        _probeProtocols = settings.Settings.ProbeProtocols;
        _checkRevocation = settings.Settings.CheckRevocation;
        foreach (var recent in settings.Settings.RecentScanTargets.Take(8))
        {
            RecentTargets.Add(recent);
        }
    }

    /// <summary>
    /// Gets or sets the function that checks CAA for a scanned certificate (see <see cref="CaaChecker"/>). Null turns
    /// the CAA check off (tests that don't set it make no DNS queries).
    /// </summary>
    public Func<ChainAnalysis, CancellationToken, Task<CaaReport>>? CaaCheck { get; set; }

    /// <summary>
    /// Gets or sets the function that validates a host name's addresses with DNSSEC. Null turns the DNSSEC line off.
    /// </summary>
    public Func<DnsName, CancellationToken, Task<DnssecResult>>? DnssecCheck { get; set; }

    /// <summary>
    /// Gets or sets the action, invoked with (leaf PEM, chain PEM), that opens a chain on the Verify page; set by the
    /// main window.
    /// </summary>
    public Action<string, string>? SendToVerifyHandler { get; set; }

    /// <summary>Gets or sets the timeout of the scan.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>Gets or sets the server to scan: a host name or IP address, optionally with a port.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(ScanCommand))]
    private string _target = string.Empty;

    /// <summary>
    /// Gets or sets a value indicating whether the scan also tests which TLS protocol versions are enabled.
    /// </summary>
    [ObservableProperty] private bool _probeProtocols;
    /// <summary>Gets or sets a value indicating whether the scan also checks revocation.</summary>
    [ObservableProperty] private bool _checkRevocation;
    /// <summary>Gets or sets the server name (SNI) to send instead of the target's host name, or empty.</summary>
    [ObservableProperty] private string _serverNameOverride = string.Empty;
    /// <summary>Gets or sets the error shown when the scan fails, or null.</summary>
    [ObservableProperty] private string? _errorMessage;
    /// <summary>Gets or sets a value indicating whether a result is shown.</summary>
    [ObservableProperty] private bool _hasResult;
    /// <summary>Gets or sets the verdict of the result shown.</summary>
    [ObservableProperty] private VerdictViewModel? _verdict;
    /// <summary>Gets or sets the title of the result: the host, with the port unless it is 443.</summary>
    [ObservableProperty] private string? _resultTitle;
    /// <summary>Gets or sets the progress or status line, or null.</summary>
    [ObservableProperty] private string? _status;
    /// <summary>
    /// Gets or sets the served chain completed with the downloaded certificates, in PEM form, or null.
    /// </summary>
    [ObservableProperty] private string? _correctedChainPem;
    /// <summary>Gets or sets a value indicating whether missing certificates are being downloaded.</summary>
    [ObservableProperty] private bool _isFetching;
    /// <summary>
    /// Gets or sets a value indicating whether the missing issuer has AIA addresses to download it from.
    /// </summary>
    [ObservableProperty] private bool _canFetchMissing;

    /// <summary>
    /// Gets or sets a value indicating whether the CAA section is shown (the check is on and a result is shown).
    /// </summary>
    [ObservableProperty] private bool _hasCaa;

    /// <summary>Gets or sets a value indicating whether CAA is being checked.</summary>
    [ObservableProperty] private bool _isCheckingCaa;

    /// <summary>
    /// Gets or sets the CAA status line, "Checking CAA…", "CAA check cancelled." or why CAA wasn't checked; null once
    /// the result is shown.
    /// </summary>
    [ObservableProperty] private string? _caaStatus;

    /// <summary>
    /// Gets or sets the line saying who issued the certificate and which CAA domain names that CA uses.
    /// </summary>
    [ObservableProperty] private string? _caaIssuer;

    /// <summary>Gets the targets scanned most recently, most recent first.</summary>
    public ObservableCollection<string> RecentTargets { get; } = [];
    /// <summary>
    /// Gets the certificate cards: the certificates in the order the server sent them, with each root that isn't sent
    /// and a missing issuer placed after the certificate it issued.
    /// </summary>
    public ObservableCollection<ChainItemViewModel> ServedItems { get; } = [];
    /// <summary>Gets the findings of the scan and, once checked, of CAA and DNSSEC, in display order.</summary>
    public ObservableCollection<FindingViewModel> Findings { get; } = [];
    /// <summary>Gets the rows of the connection details.</summary>
    public ObservableCollection<DetailRow> ConnectionRows { get; } = [];
    /// <summary>Gets the TLS protocol versions tested.</summary>
    public ObservableCollection<ProtocolViewModel> Protocols { get; } = [];
    /// <summary>Gets the CAA record sets that apply to the certificate's names.</summary>
    public ObservableCollection<CaaSetViewModel> CaaSets { get; } = [];
    /// <summary>Gets the CAA findings, in display order.</summary>
    public ObservableCollection<FindingViewModel> CaaFindings { get; } = [];

    /// <summary>Gets a value indicating whether protocol versions were tested.</summary>
    public bool HasProtocols => Protocols.Count > 0;
    /// <summary>Gets a value indicating whether there is a corrected chain.</summary>
    public bool HasCorrectedChain => !string.IsNullOrEmpty(CorrectedChainPem);

    /// <summary>Raises the change notification of <see cref="HasCorrectedChain"/>.</summary>
    partial void OnCorrectedChainPemChanged(string? value) => OnPropertyChanged(nameof(HasCorrectedChain));

    /// <summary>Returns whether a target is entered.</summary>
    private bool CanScan() => !string.IsNullOrWhiteSpace(Target);

    /// <summary>
    /// Scans the target, shows the result, then runs the CAA and DNSSEC checks. When another result is shown meanwhile
    /// (see <see cref="_version"/>), the scan's outcome is ignored.
    /// </summary>
    [RelayCommand(CanExecute = nameof(CanScan), IncludeCancelCommand = true)]
    private async Task ScanAsync(CancellationToken cancellationToken)
    {
        var version = _version;
        ErrorMessage = null;
        Status = (ProbeProtocols, CheckRevocation) switch
        {
            (true, true) => "Connecting, testing protocol versions and checking revocation…",
            (true, false) => "Connecting and testing protocol versions…",
            (false, true) => "Connecting and checking revocation…",
            _ => "Connecting…",
        };
        CorrectedChainPem = null;
        var request = new TlsScanRequest
        {
            Target = Target,
            ProbeProtocolVersions = ProbeProtocols,
            CheckRevocation = CheckRevocation,
            ServerNameOverride = string.IsNullOrWhiteSpace(ServerNameOverride) ? null : ServerNameOverride.Trim(),
            Timeout = Timeout,
        };

        try
        {
            var result = await Task.Run(() => new TlsScanner(_trustStore(), _revocationTransport).ScanAsync(request, cancellationToken), cancellationToken);
            if (version != _version)
            {
                return;
            }

            Apply(result);
            // Remember what was scanned: the box may have been changed meanwhile.
            Remember(request.Target.Trim());
            Status = null;

            // The result is shown first; Cancel now stops only the follow-up checks (CAA and DNSSEC).
            await FollowUpAsync(result, version, cancellationToken);
        }
        catch (Exception) when (version != _version)
        {
            // Another result (e.g. a Scan List row) is shown now: this scan's error or cancellation doesn't belong to
            // it.
        }
        catch (OperationCanceledException)
        {
            Status = "Scan cancelled.";
        }
        catch (Exception ex)
        {
            ErrorMessage = ex is TlsScanException ? ex.Message : $"Scan failed: {ex.Message}";
            Status = null;
            HasResult = false;
            _result = null;
        }
    }

    /// <summary>
    /// Shows a scan made elsewhere (a row of the Scan List) as if it had just been run here. It doesn't connect and
    /// doesn't change the recent targets. A scan that is running is cancelled, and it and a download of missing
    /// certificates that is running are ignored when they finish.
    /// </summary>
    /// <param name="target">The target the result is for.</param>
    /// <param name="result">The scan result.</param>
    public void ShowResult(string target, TlsScanResult result)
    {
        Supersede();
        Target = target;
        ServerNameOverride = string.Empty;
        ErrorMessage = null;
        Status = null;
        Apply(result);
        _ = FollowUpAsync(result, _version, CancellationToken.None);
    }

    /// <summary>
    /// Scans <paramref name="target"/> as if it had been typed in and Scan pressed (Open on a Scan List row that
    /// couldn't be scanned, a recent target, Scan server on Redirect Check). A scan that is running is cancelled and
    /// ignored, like in <see cref="ShowResult"/>, and the new scan starts once it has stopped; nothing is scanned if
    /// another row is opened meanwhile.
    /// </summary>
    /// <param name="target">The target to scan.</param>
    /// <param name="serverName">The server name (SNI) to send, or null to send the target's host name.</param>
    /// <returns>Completes when the new scan has finished. It never fails: the scan shows its own errors.</returns>
    public async Task ScanTargetAsync(string target, string? serverName = null)
    {
        var version = Supersede();
        var running = ScanCommand.ExecutionTask;
        Target = target;
        ServerNameOverride = serverName ?? string.Empty;
        if (running is not null)
        {
            // ScanAsync catches its exceptions, so this only waits.
            await running;
        }

        if (version == _version && ScanCommand.CanExecute(null))
        {
            await ScanCommand.ExecuteAsync(null);
        }
    }

    /// <summary>
    /// Makes running work ignore its outcome (see <see cref="_version"/>), cancels the follow-up checks and a running
    /// scan, and returns the new version. The result shown stays until another one replaces it, so its follow-up checks
    /// are shown as cancelled here: they no longer update the page themselves.
    /// </summary>
    private int Supersede()
    {
        var version = ++_version;
        CancelFollowUps();
        if (IsCheckingCaa)
        {
            IsCheckingCaa = false;
            CaaStatus = CaaCancelled;
        }

        if (ConnectionRows.Any(r => r is { Label: DnssecLabel, Value: DnssecChecking }))
        {
            SetDnssecRow(DnssecCancelled);
        }

        if (ScanCommand.IsRunning)
        {
            ScanCommand.Cancel();
        }

        return version;
    }

    /// <summary>
    /// Puts a target at the top of the recent targets (8 at most) and saves them with the scan options.
    /// </summary>
    private void Remember(string target)
    {
        var recent = _settings.Settings.RecentScanTargets;
        recent.RemoveAll(t => string.Equals(t, target, StringComparison.OrdinalIgnoreCase));
        recent.Insert(0, target);
        if (recent.Count > 8)
        {
            recent.RemoveRange(8, recent.Count - 8);
        }

        _settings.Settings.ProbeProtocols = ProbeProtocols;
        _settings.Settings.CheckRevocation = CheckRevocation;
        _settings.Save();
        RecentTargets.Clear();
        foreach (var item in recent)
        {
            RecentTargets.Add(item);
        }
    }

    /// <summary>Inserts a card after the card with the given fingerprint, or at the end when there is none.</summary>
    private void InsertServedAfter(string fingerprint, ChainItemViewModel item)
    {
        var index = ServedItems.ToList().FindIndex(i => i.Fingerprint == fingerprint);
        ServedItems.Insert(index < 0 ? ServedItems.Count : index + 1, item);
    }

    /// <summary>
    /// Returns the (certificate, issuer) fingerprint pairs: each link of the chain and of each cross-signed path, and
    /// the certificate below a CA that the CA's cross-signed copy can also verify (same name and key).
    /// </summary>
    private static HashSet<(string Certificate, string Issuer)> IssuerLinks(ChainAnalysis analysis)
    {
        var links = new HashSet<(string, string)>();
        var chain = analysis.Chain.Select(e => e.Certificate.Sha256Fingerprint).ToList();
        for (var k = 0; k + 1 < chain.Count; k++)
        {
            links.Add((chain[k], chain[k + 1]));
        }

        foreach (var path in analysis.CrossSignedPaths)
        {
            var certificates = analysis.CrossSignedPathCertificates(path).Select(c => c.Sha256Fingerprint).ToList();
            for (var j = 0; j + 1 < certificates.Count; j++)
            {
                links.Add((certificates[j], certificates[j + 1]));
            }

            if (path.ChainIndex > 0)
            {
                links.Add((chain[path.ChainIndex - 1], certificates[0]));
            }
        }

        return links;
    }

    /// <summary>
    /// Shows a scan result: the connection details, the protocol versions and the certificate cards; the CAA and DNSSEC
    /// results are cleared until checked again.
    /// </summary>
    private void Apply(TlsScanResult result)
    {
        _result = result;
        var analysis = result.Analysis;
        var now = DateTimeOffset.UtcNow;
        ResultTitle = result.Port == 443 ? result.Host : $"{result.Host}:{result.Port}";

        ConnectionRows.Clear();
        ConnectionRows.Add(new DetailRow("Address", $"{result.RemoteAddress} port {result.Port}"));
        ConnectionRows.Add(new DetailRow("Server name (SNI)", result.ServerName ?? "(none — connected by IP address)"));
        ConnectionRows.Add(new DetailRow("Protocol", result.Protocol ?? "—"));
        ConnectionRows.Add(new DetailRow("Cipher", result.Cipher ?? "—", true));
        ConnectionRows.Add(new DetailRow("Handshake", $"{result.HandshakeDuration.TotalMilliseconds.ToString("0", CultureInfo.InvariantCulture)} ms"));
        var staple = result.Revocation?.StapledResponse;
        ConnectionRows.Add(new DetailRow("OCSP stapling",
            !result.OcspStapled ? "No" : staple is null ? "Yes" : staple.IsDefinitive ? "Yes · valid response" : "Yes · response not valid"));
        ConnectionRows.Add(new DetailRow("Revocation", RevocationLineViewModel.Summarize(result.Revocation)));
        ConnectionRows.Add(new DetailRow("Certificates sent", result.ServedCertificates.Count.ToString(CultureInfo.InvariantCulture)));

        Protocols.Clear();
        foreach (var protocol in result.Protocols)
        {
            Protocols.Add(new ProtocolViewModel(protocol));
        }

        OnPropertyChanged(nameof(HasProtocols));

        ServedItems.Clear();
        var chainByFingerprint = analysis.Chain.ToDictionary(e => e.Certificate.Sha256Fingerprint, StringComparer.Ordinal);
        for (var i = 0; i < result.ServedCertificates.Count; i++)
        {
            var info = result.ServedCertificates[i];
            var badges = new List<string> { $"Sent #{i + 1}" };
            string role;
            IReadOnlyList<Finding> findings;
            if (chainByFingerprint.TryGetValue(info.Sha256Fingerprint, out var element))
            {
                role = ChainItemViewModel.RoleText(element.Role);
                findings = element.Findings;
                var chainPosition = analysis.Chain.ToList().IndexOf(element);
                if (chainPosition > 0 && analysis.Chain[chainPosition - 1].ProvidedIndex is { } prior && prior > i)
                {
                    badges.Add("Out of order");
                }

                if (element.Role == ChainRole.Root)
                {
                    badges.Add("Not needed");
                }

                if (ChainItemViewModel.PublicListBadge(element) is { } publicList)
                {
                    badges.Add(publicList);
                }
            }
            else if (ChainItemViewModel.CrossSignedRole(analysis, info) is var (crossSignedRole, crossSignedBadges))
            {
                findings = analysis.Findings.Where(f => f.CertificateFingerprint == info.Sha256Fingerprint).ToList();
                role = crossSignedRole;
                if (info.IsSelfSigned)
                {
                    badges.Add("Not needed");
                }

                badges.AddRange(crossSignedBadges);
            }
            else
            {
                findings = analysis.Findings.Where(f => f.CertificateFingerprint == info.Sha256Fingerprint).ToList();
                role = ChainItemViewModel.UnusedVersionRole(info, findings) is { } versionRole ? versionRole
                    : findings.Any(f => f.Code == FindingCode.CrossSignedExtra) ? "ALTERNATE CA (EXTRA)"
                    : findings.Any(f => f.Code == FindingCode.DuplicateCertificate) ? "DUPLICATE"
                    : findings.Any(f => f.Title.StartsWith("Not linked", StringComparison.Ordinal)) ? "NOT LINKED (INTERMEDIATE MISSING)"
                    : "NOT PART OF THE CHAIN";
            }

            if (findings.Count == 0 && analysis.Findings.Any(f => f.Code == FindingCode.DuplicateCertificate && f.CertificateFingerprint == info.Sha256Fingerprint))
            {
                badges.Add("Duplicate");
            }

            ServedItems.Add(ChainItemViewModel.FromCertificate(info, role, findings, badges, now, result.Revocation?.For(info.Sha256Fingerprint)));
        }

        // A root that isn't sent and a missing issuer go right after the certificate they issued, ahead of any
        // certificates the server sends after it (e.g. a cross-signed path), so the "issued by" line points at them.
        for (var k = 1; k < analysis.Chain.Count; k++)
        {
            var element = analysis.Chain[k];
            if (element.Source == CertificateSource.Provided)
            {
                continue;
            }

            List<string> badges = [ChainItemViewModel.SourceBadge(element), ChainItemViewModel.TrustBadge(element.IsTrustedRoot)];
            if (ChainItemViewModel.PublicListBadge(element) is { } publicList)
            {
                badges.Add(publicList);
            }

            InsertServedAfter(analysis.Chain[k - 1].Certificate.Sha256Fingerprint,
                ChainItemViewModel.FromCertificate(element.Certificate, "ROOT CA · NOT SENT", element.Findings, badges, now));
        }

        // Likewise the root a cross-signed path leads to, right after the last certificate of the path the server
        // sends; only once when several paths lead to it.
        var rootCards = new HashSet<string>(StringComparer.Ordinal);
        foreach (var path in analysis.CrossSignedPaths)
        {
            if (ChainItemViewModel.ForCrossSignedRoot(path, "ROOT CA · CROSS-SIGNED PATH · NOT SENT", [], now) is { } rootCard &&
                rootCards.Add(path.Root!.Sha256Fingerprint))
            {
                InsertServedAfter(path.Certificates[^1].Sha256Fingerprint, rootCard);
            }
        }

        if (analysis.Missing is not null)
        {
            InsertServedAfter(analysis.Missing.NeededByFingerprint, ChainItemViewModel.ForMissing(analysis.Missing));
        }

        // The "issued by" connector is drawn only between a certificate and the one that really issued it.
        var links = IssuerLinks(analysis);
        for (var i = 0; i < ServedItems.Count; i++)
        {
            var next = i + 1 < ServedItems.Count ? ServedItems[i + 1] : null;
            ServedItems[i].ShowConnector = next is not null && ServedItems[i].Fingerprint is { } fingerprint &&
                                           (next.IsMissing
                                               ? analysis.Missing?.NeededByFingerprint == fingerprint
                                               : next.Fingerprint is { } issuer && links.Contains((fingerprint, issuer)));
        }

        CanFetchMissing = analysis.Missing?.CaIssuerUrls.Count > 0;
        CorrectedChainPem = null;
        _caa = null;
        _dnssec = null;
        CaaSets.Clear();
        CaaFindings.Clear();
        CaaIssuer = null;
        CaaStatus = null;
        HasCaa = CaaCheck is not null;
        ShowFindings();
        HasResult = true;
    }

    /// <summary>
    /// Shows the findings list and the verdict: the scan's findings and, once checked, the CAA findings and the DNSSEC
    /// status.
    /// </summary>
    private void ShowFindings()
    {
        if (_result is not { } result)
        {
            return;
        }

        Findings.Clear();
        // Only the DNSSEC status finding: the DNSSEC page has the zone's details.
        var all = result.AllFindings.Concat(_caa?.AllFindings ?? []).Concat(_dnssec is { } dnssec ? [dnssec.Findings[0]] : []).ToList();
        foreach (var finding in FindingViewModel.Sort(all))
        {
            Findings.Add(finding);
        }

        var notRevoked = result.Revocation?.Results.Where(r => r.Status != RevocationStatus.NotChecked).ToList() is { Count: > 0 } checkedResults &&
                         checkedResults.All(r => r.Status == RevocationStatus.Good);
        Verdict = VerdictViewModel.FromFindings(all, $"{ResultTitle} is configured correctly", notRevoked
            ? "The certificate is valid for this host and has not been revoked, the chain is complete and in order, and modern TLS is enabled."
            : "The certificate is valid for this host, the chain is complete and in order, and modern TLS is enabled.");
    }

    /// <summary>
    /// Runs the checks that follow a scan (CAA and DNSSEC) together; Cancel or another result stops both.
    /// </summary>
    private async Task FollowUpAsync(TlsScanResult result, int version, CancellationToken cancellationToken)
    {
        CancelFollowUps();
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _followUpCancel = cancel;
        try
        {
            await Task.WhenAll(CheckCaaAsync(result, version, cancel.Token), CheckDnssecAsync(result, version, cancel.Token));
        }
        finally
        {
            if (ReferenceEquals(_followUpCancel, cancel))
            {
                _followUpCancel = null;
            }
        }
    }

    /// <summary>Cancels the running follow-up checks, if any.</summary>
    private void CancelFollowUps()
    {
        try
        {
            _followUpCancel?.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // The checks have just ended and disposed of their cancellation source.
        }
    }

    /// <summary>
    /// Checks CAA for the certificate of <paramref name="result"/> and adds the section and its findings, unless
    /// another result is shown by then (see <see cref="_version"/>). Never throws: a cancellation or failure is shown
    /// in the section.
    /// </summary>
    private async Task CheckCaaAsync(TlsScanResult result, int version, CancellationToken cancellationToken)
    {
        if (CaaCheck is not { } check)
        {
            return;
        }

        bool Current() => version == _version && ReferenceEquals(_result, result);
        IsCheckingCaa = true;
        CaaStatus = "Checking CAA…";
        try
        {
            var report = await Task.Run(() => check(result.Analysis, cancellationToken), cancellationToken);
            if (!Current())
            {
                return;
            }

            ShowCaa(report);
            CaaStatus = null;
        }
        catch (OperationCanceledException) when (Current())
        {
            CaaStatus = CaaCancelled;
        }
        catch (Exception ex) when (Current() && ex is not OperationCanceledException)
        {
            CaaStatus = $"CAA wasn't checked: {ex.Message}";
        }
        catch (Exception)
        {
            // Another result is shown now: this check doesn't belong to it.
        }
        finally
        {
            if (Current())
            {
                IsCheckingCaa = false;
            }
        }
    }

    /// <summary>
    /// Validates the host name's addresses with DNSSEC and adds a DNSSEC row to the connection details and its status
    /// finding to the findings; skipped for an IP address. Never throws.
    /// </summary>
    private async Task CheckDnssecAsync(TlsScanResult result, int version, CancellationToken cancellationToken)
    {
        if (DnssecCheck is not { } check || System.Net.IPAddress.TryParse(result.Host.Trim('[', ']'), out _))
        {
            return;
        }

        bool Current() => version == _version && ReferenceEquals(_result, result);
        SetDnssecRow(DnssecChecking);
        try
        {
            var name = DnsName.Parse(result.Host);
            var dnssec = await Task.Run(() => check(name, cancellationToken), cancellationToken);
            if (!Current())
            {
                return;
            }

            // The findings first: the row's new value is the sign that the check is done.
            _dnssec = dnssec;
            ShowFindings();
            SetDnssecRow(dnssec.Status switch
            {
                DnssecStatus.Secure => "Secure (validated from the root)",
                DnssecStatus.Insecure => "Not signed",
                DnssecStatus.Bogus => $"Validation fails: {DnssecReport.Sentence(dnssec.Reason)}",
                _ => $"Not checked: {DnssecReport.Sentence(dnssec.Reason)}",
            });
        }
        catch (Exception) when (Current())
        {
            SetDnssecRow(cancellationToken.IsCancellationRequested ? DnssecCancelled : "Not checked");
        }
        catch (Exception)
        {
            // Another result is shown now.
        }
    }

    /// <summary>Adds the DNSSEC row to the connection details, or replaces its value.</summary>
    private void SetDnssecRow(string value)
    {
        var index = ConnectionRows.ToList().FindIndex(r => r.Label == DnssecLabel);
        var row = new DetailRow(DnssecLabel, value);
        if (index < 0)
        {
            ConnectionRows.Add(row);
        }
        else
        {
            ConnectionRows[index] = row;
        }
    }

    /// <summary>
    /// Shows a CAA report: the issuer line, the record sets and their findings, then the findings list again.
    /// </summary>
    private void ShowCaa(CaaReport report)
    {
        _caa = report;
        var issuer = $"Issued by {report.IssuerName}";
        CaaIssuer = report.IssuerKind switch
        {
            CaaIssuerKind.Known => $"{issuer} · its CAA domains (CCADB): {string.Join(", ", report.IssuerDomains)}",
            CaaIssuerKind.NoDomainsListed => $"{issuer} · CCADB lists no CAA domains for this CA",
            CaaIssuerKind.ListUnavailable => $"{issuer} · CCADB's list of CAA identifiers isn't loaded",
            CaaIssuerKind.PrivateCa => $"{issuer} · private CA",
            _ => $"{issuer} · not in CCADB's list of CAA identifiers",
        };
        CaaSets.Clear();
        foreach (var set in report.Sets)
        {
            CaaSets.Add(new CaaSetViewModel(set));
        }

        CaaFindings.Clear();
        foreach (var finding in FindingViewModel.Sort(report.Findings))
        {
            CaaFindings.Add(finding);
        }

        ShowFindings();
    }

    /// <summary>
    /// Returns the served chain in the correct order, as exports write it: the certificate, the intermediates, then the
    /// cross-signed copy of the root that clients without that root need (see
    /// <see cref="ChainAnalysis.IssuerCertificates"/>). A cross-signed copy of an intermediate that some clients need is
    /// kept, since the server sends it. No roots.
    /// </summary>
    private IReadOnlyList<CertificateInfo> CorrectlyOrdered()
    {
        if (_result?.Analysis is not { Chain.Count: > 0 } analysis)
        {
            return [];
        }

        var served = _result.ServedCertificates.Select(c => c.Sha256Fingerprint).ToHashSet(StringComparer.Ordinal);
        return analysis.IssuerCertificates(includeRoot: false, includeOptional: true).Prepend(analysis.Chain[0].Certificate)
            .Where(c => served.Contains(c.Sha256Fingerprint))
            .ToList();
    }

    /// <summary>Copies the certificates exactly as the server sent them to the clipboard, in PEM form.</summary>
    [RelayCommand]
    private async Task CopyServedChainAsync()
    {
        if (_result is null)
        {
            return;
        }

        Status = await _platform.TryCopyTextAsync(CertificateExporter.ToPemBundle(_result.ServedCertificates),
            "The certificates exactly as sent by the server were copied to the clipboard.");
    }

    /// <summary>
    /// Downloads the missing issuer certificates from their AIA addresses and offers the corrected chain, unless the
    /// chain they complete breaks a path length limit or another result is shown by the time the download ends.
    /// </summary>
    /// <param name="cancellationToken">Cancels the download; the result shown stays as it is.</param>
    [RelayCommand(IncludeCancelCommand = true)]
    private async Task FetchMissingAsync(CancellationToken cancellationToken)
    {
        var shown = _result;
        var analysis = shown?.Analysis;
        if (analysis?.Missing is null)
        {
            return;
        }

        // The download completes only the result shown when it started: not another result shown by the time it ends (a
        // new scan, a Scan List row), nor one that a scan started since then replaces, or clears when it fails.
        var version = _version;
        var scan = ScanCommand.ExecutionTask;
        bool Superseded() => version != _version || !ReferenceEquals(_result, shown) || !ReferenceEquals(ScanCommand.ExecutionTask, scan);

        IsFetching = true;
        Status = "Downloading the missing intermediate certificate(s)…";
        try
        {
            var start = analysis.Chain.Last(e => e.Source == CertificateSource.Provided).Certificate;
            var served = CorrectlyOrdered();
            var trustStore = _trustStore();
            var (pems, log, reachedTrusted, problem) = await Task.Run(async () =>
            {
                using var certificate = OsslCertificate.FromPem(start.Pem);
                var fetched = await new IntermediateFetcher(_downloader, trustStore).FetchAsync(certificate, cancellationToken);
                try
                {
                    var downloads = fetched.Certificates.Where(c => !c.Info.IsSelfSigned).ToList();
                    var problem = downloads.Count == 0 ? null : PathLengthProblem(trustStore, served, downloads, cancellationToken);
                    return (downloads.Select(c => c.ToPem()).ToList(), fetched.Log, fetched.ReachedTrustedRoot, problem);
                }
                finally
                {
                    fetched.Certificates.ToList().ForEach(c => c.Dispose());
                }
            }, cancellationToken);

            if (Superseded())
            {
                return;
            }

            // Cancel can come after the last step that notices it.
            cancellationToken.ThrowIfCancellationRequested();

            if (pems.Count == 0 && reachedTrusted)
            {
                // The missing issuer is a root this computer trusts (Windows downloads roots on first use).
                Status = "The server's chain is complete. " + (log.LastOrDefault() ?? string.Empty) + " Scan again to update the result.";
                return;
            }

            if (pems.Count == 0)
            {
                Status = "Could not download the missing certificate. " + (log.LastOrDefault() ?? string.Empty);
                return;
            }

            if (problem is not null)
            {
                Status = $"Downloaded {VerdictViewModel.Plural(pems.Count, "certificate")}, but the chain they complete breaks a path length limit " +
                         $"({problem}), so clients would reject it and it isn't offered. Ask the certificate authority for the intermediate " +
                         "certificate that belongs with this certificate.";
                return;
            }

            CorrectedChainPem = CertificateExporter.ToPemBundle(served) + string.Concat(pems);
            Status = $"Downloaded {VerdictViewModel.Plural(pems.Count, "certificate")}. Install the corrected chain below on the server.";
        }
        catch (Exception) when (Superseded())
        {
            // Another result is shown now: the download's failure doesn't belong to it.
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            Status = "Download cancelled.";
        }
        catch (Exception ex)
        {
            Status = $"Download failed: {ex.Message}";
        }
        finally
        {
            IsFetching = false;
        }
    }

    /// <summary>
    /// Returns the title of a path length problem in the chain the server would send with <paramref name="downloads"/>
    /// added after <paramref name="served"/>, or null. Downloads are only checked for their signatures while they are
    /// fetched, and the first issuer the CA's address serves can be one that clients reject (e.g. a cross-signed copy
    /// with a path length limit).
    /// </summary>
    private static string? PathLengthProblem(ITrustStore trustStore, IReadOnlyList<CertificateInfo> served, IReadOnlyList<OsslCertificate> downloads,
        CancellationToken cancellationToken)
    {
        var corrected = served.Select(c => OsslCertificate.FromPem(c.Pem)).ToList();
        try
        {
            var analysis = new ChainAnalyzer(trustStore).Analyze([.. corrected, .. downloads], null,
                new ChainAnalysisOptions { SourceKind = ChainSourceKind.ServerSent }, cancellationToken);
            var downloaded = downloads.Select(c => c.Sha256Fingerprint).ToHashSet(StringComparer.Ordinal);
            return analysis.Findings.FirstOrDefault(f => f.Code == FindingCode.PathLengthExceeded &&
                                                         (f.Severity == Severity.Error || downloaded.Contains(f.CertificateFingerprint ?? string.Empty)))?.Title;
        }
        finally
        {
            corrected.ForEach(c => c.Dispose());
        }
    }

    /// <summary>Copies the corrected chain to the clipboard.</summary>
    [RelayCommand]
    private async Task CopyCorrectedChainAsync()
    {
        if (CorrectedChainPem is not null)
        {
            Status = await _platform.TryCopyTextAsync(CorrectedChainPem,
                "Corrected chain copied to the clipboard.");
        }
    }

    /// <summary>
    /// Opens the chain on the Verify page: the corrected chain when there is one, otherwise the served chain in the
    /// correct order, or the first certificate sent when that is empty.
    /// </summary>
    [RelayCommand]
    private void SendToVerify()
    {
        if (_result is null || _result.ServedCertificates.Count == 0)
        {
            return;
        }

        var ordered = HasCorrectedChain
            ? Core.Certificates.PemParser.Parse(CorrectedChainPem).Select(b => b.Pem).ToList()
            : CorrectlyOrdered().Select(c => c.Pem).ToList();
        if (ordered.Count == 0)
        {
            ordered = [_result.ServedCertificates[0].Pem];
        }

        SendToVerifyHandler?.Invoke(ordered[0], string.Concat(ordered.Skip(1)));
    }

    /// <summary>
    /// Scans a recent target with the server name (SNI) in the box, after a scan that is running stops.
    /// </summary>
    [RelayCommand]
    private void UseRecent(string target)
    {
        // The task never fails: the scan shows its own errors.
        _ = ScanTargetAsync(target, ServerNameOverride);
    }
}
