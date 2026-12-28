using System.Collections.ObjectModel;
using System.Globalization;
using CertCheck.App.Services;
using CertCheck.Core.Analysis;
using CertCheck.Core.Revocation;
using CertCheck.Core.Tls;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CertCheck.App.ViewModels;

/// <summary>"Scan List": scans many hosts at once and shows one summary row per host.</summary>
public sealed partial class ScanListViewModel : ViewModelBase
{
    /// <summary>The most hosts scanned at the same time.</summary>
    public const int MaxConcurrentScans = 6;

    private readonly IPlatformServices _platform;
    private readonly ISettingsStore _settings;
    private readonly Func<ITrustStore> _trustStore;
    private readonly IRevocationTransport _revocationTransport;

    /// <summary>
    /// Initializes a new instance of the <see cref="ScanListViewModel"/> class with the list and options last used.
    /// </summary>
    /// <param name="platform">The platform services, for the clipboard.</param>
    /// <param name="settings">The settings, which keep the list and its options.</param>
    /// <param name="trustStore">Returns the trust store the certificates are checked against.</param>
    /// <param name="revocationTransport">Network access for OCSP and CRL checks.</param>
    public ScanListViewModel(IPlatformServices platform, ISettingsStore settings, Func<ITrustStore> trustStore,
        IRevocationTransport revocationTransport)
    {
        _platform = platform;
        _settings = settings;
        _trustStore = trustStore;
        _revocationTransport = revocationTransport;
        _listText = string.Join("\n", settings.Settings.ScanList);
        _probeProtocols = settings.Settings.ScanListProbeProtocols;
        _checkRevocation = settings.Settings.ScanListCheckRevocation;
        Rows.CollectionChanged += (_, _) => OnPropertyChanged(nameof(HasRows));
    }

    /// <summary>Gets or sets the timeout of each scan.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Gets or sets the action, invoked with (target, stored result or null), that shows a row's details on the Scan
    /// Website page; set by the main window.
    /// </summary>
    public Action<string, TlsScanResult?>? OpenHandler { get; set; }

    /// <summary>Gets or sets the targets, one per line; lines starting with <c>#</c> are comments.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(ScanAllCommand))]
    private string _listText;

    /// <summary>
    /// Gets or sets a value indicating whether each scan also tests which TLS protocol versions are enabled.
    /// </summary>
    [ObservableProperty] private bool _probeProtocols;
    /// <summary>Gets or sets a value indicating whether each scan also checks revocation.</summary>
    [ObservableProperty] private bool _checkRevocation;
    /// <summary>
    /// Gets or sets the summary line of the scan, e.g. "12 hosts: 1 expired, 2 chain problems"; null before one.
    /// </summary>
    [ObservableProperty] private string? _summary;
    /// <summary>Gets or sets the progress or status line, or null.</summary>
    [ObservableProperty] private string? _status;

    /// <summary>Gets or sets a value indicating whether a scan is running.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(ScanAllCommand))]
    [NotifyCanExecuteChangedFor(nameof(RescanCommand))]
    [NotifyCanExecuteChangedFor(nameof(CancelCommand))]
    private bool _isBusy;

    /// <summary>Gets the rows of the table.</summary>
    public ObservableCollection<ScanListRowViewModel> Rows { get; } = [];

    /// <summary>Gets a value indicating whether the table has rows.</summary>
    public bool HasRows => Rows.Count > 0;

    /// <summary>Saves the list as typed, comments included, in the settings.</summary>
    public void SaveList()
    {
        _settings.Settings.ScanList = [.. ScanTargetList.Lines(ListText)];
        _settings.Save();
    }

    /// <summary>
    /// Keeps the settings in step with the editor, in memory only: the next save of the settings writes the list.
    /// </summary>
    partial void OnListTextChanged(string value) => _settings.Settings.ScanList = [.. ScanTargetList.Lines(value)];

    /// <summary>Returns whether no scan is running and the list has a target.</summary>
    private bool CanScanAll() => !IsBusy && ScanTargetList.Parse(ListText).Count > 0;

    /// <summary>Returns whether no scan is running.</summary>
    private bool CanRescan() => !IsBusy;

    /// <summary>
    /// Saves the list and its options, scans every target (<see cref="MaxConcurrentScans"/> at a time), then sorts the
    /// rows and summarizes them.
    /// </summary>
    [RelayCommand(CanExecute = nameof(CanScanAll), IncludeCancelCommand = true)]
    private async Task ScanAllAsync(CancellationToken cancellationToken)
    {
        // The list is read once: editing the text while the scan runs doesn't change the rows being scanned.
        var targets = ScanTargetList.Parse(ListText);
        _settings.Settings.ScanListProbeProtocols = ProbeProtocols;
        _settings.Settings.ScanListCheckRevocation = CheckRevocation;
        SaveList();

        IsBusy = true;
        Summary = null;
        try
        {
            Rows.Clear();
            var work = new List<ScanListRowViewModel>();
            foreach (var target in targets)
            {
                var row = new ScanListRowViewModel(target.Text);
                Rows.Add(row);
                if (target.Error is { } error)
                {
                    row.MarkFailed(error);
                }
                else
                {
                    work.Add(row);
                }
            }

            UpdateProgress();
            using var slots = new SemaphoreSlim(MaxConcurrentScans);
            var probe = ProbeProtocols;
            var revocation = CheckRevocation;
            var timeout = Timeout;
            await Task.WhenAll(work.Select(row => ScanRowAsync(row, slots, probe, revocation, timeout, cancellationToken)));

            foreach (var row in Rows.Where(r => r.State is ScanListRowState.Queued or ScanListRowState.Scanning))
            {
                row.MarkCancelled();
            }

            SortRows();
            RebuildSummary();
        }
        finally
        {
            Status = null;
            IsBusy = false;
        }
    }

    /// <summary>Scans one row once a slot is free, and updates the progress line when it is done.</summary>
    private async Task ScanRowAsync(ScanListRowViewModel row, SemaphoreSlim slots, bool probe, bool revocation, TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        var acquired = false;
        try
        {
            await slots.WaitAsync(cancellationToken);
            acquired = true;
            await ScanOneAsync(row, probe, revocation, timeout, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // The row is marked cancelled once every worker has stopped.
        }
        finally
        {
            if (acquired)
            {
                slots.Release();
            }

            UpdateProgress();
        }
    }

    /// <summary>
    /// Scans one row and records its result or failure; only a cancellation of <paramref name="cancellationToken"/> is
    /// thrown.
    /// </summary>
    private async Task ScanOneAsync(ScanListRowViewModel row, bool probe, bool revocation, TimeSpan timeout, CancellationToken cancellationToken)
    {
        row.MarkScanning();
        var request = new TlsScanRequest
        {
            Target = row.Target,
            ProbeProtocolVersions = probe,
            CheckRevocation = revocation,
            Timeout = timeout,
        };

        try
        {
            var result = await Task.Run(() => new TlsScanner(_trustStore(), _revocationTransport).ScanAsync(request, cancellationToken), cancellationToken);
            row.MarkDone(result, DateTimeOffset.UtcNow);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            row.MarkFailed(ex is TlsScanException ? ex.Message : $"Scan failed: {ex.Message}");
        }
    }

    /// <summary>Cancels the running scan, of the whole list or of one row.</summary>
    [RelayCommand(CanExecute = nameof(IsBusy))]
    private void Cancel()
    {
        ScanAllCommand.Cancel();
        RescanCommand.Cancel();
    }

    /// <summary>
    /// Scans one row again with the current options, then sorts and summarizes the rows again; a cancelled row is marked
    /// so.
    /// </summary>
    [RelayCommand(CanExecute = nameof(CanRescan))]
    private async Task RescanAsync(ScanListRowViewModel row, CancellationToken cancellationToken)
    {
        Status = null;
        IsBusy = true;
        try
        {
            try
            {
                await ScanOneAsync(row, ProbeProtocols, CheckRevocation, Timeout, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                row.MarkCancelled();
            }

            SortRows();
            RebuildSummary();
        }
        finally
        {
            IsBusy = false;
        }
    }

    /// <summary>
    /// Shows a row on the Scan Website page: its stored result, or a live scan when it couldn't be scanned.
    /// </summary>
    [RelayCommand]
    private void Open(ScanListRowViewModel row)
    {
        if (row.CanOpen)
        {
            OpenHandler?.Invoke(row.Target, row.Result);
        }
    }

    /// <summary>Copies the table to the clipboard as tab-separated text, with a header line.</summary>
    [RelayCommand]
    private async Task CopyAsync()
    {
        var lines = new List<string> { "Target\tResult\tExpires\tChain" };
        lines.AddRange(Rows.Select(r => string.Join('\t', new[] { r.Target, r.ResultText, r.ExpiresText, r.ChainText }.Select(Flatten))));
        Status = await _platform.TryCopyTextAsync(string.Join("\n", lines),
            "The table was copied to the clipboard.");
    }

    /// <summary>Replaces tabs and line breaks with spaces, so a value stays in its cell when pasted.</summary>
    private static string Flatten(string value) => value.Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ');

    /// <summary>Updates the progress line while a scan is running.</summary>
    private void UpdateProgress()
    {
        if (IsBusy)
        {
            var done = Rows.Count(r => r.State is ScanListRowState.Done or ScanListRowState.Failed);
            Status = string.Create(CultureInfo.InvariantCulture, $"Scanning… {done} of {Rows.Count} done");
        }
    }

    /// <summary>
    /// Moves the rows into <see cref="ScanListRowViewModel.SortKey"/> order (ties by target) without recreating them.
    /// </summary>
    private void SortRows()
    {
        var sorted = Rows.OrderBy(r => r.SortKey).ThenBy(r => r.Target, StringComparer.OrdinalIgnoreCase).ToList();
        for (var i = 0; i < sorted.Count; i++)
        {
            var current = Rows.IndexOf(sorted[i]);
            if (current != i)
            {
                Rows.Move(current, i);
            }
        }
    }

    /// <summary>
    /// Rebuilds the summary line from the rows: the number of hosts, then how many have each kind of problem.
    /// </summary>
    private void RebuildSummary()
    {
        var done = Rows.Where(r => r.State == ScanListRowState.Done).ToList();
        var parts = new List<string>();

        void Add(int count, string text)
        {
            if (count > 0)
            {
                parts.Add(string.Create(CultureInfo.InvariantCulture, $"{count} {text}"));
            }
        }

        var chainProblems = done.Count(r => r.HasChainProblem);
        Add(done.Count(r => r.IsExpired), "expired");
        Add(done.Count(r => r.IsExpiringSoon), "expiring within 30 days");
        if (chainProblems > 0)
        {
            parts.Add(VerdictViewModel.Plural(chainProblems, "chain problem"));
        }

        Add(done.Count(r => r.Severity >= Severity.Warning && !r.IsExpired && !r.IsExpiringSoon && !r.HasChainProblem), "with other problems");
        Add(Rows.Count(r => r.State == ScanListRowState.Failed), "could not be scanned");
        Add(Rows.Count(r => r.State == ScanListRowState.Cancelled), "cancelled");

        Summary = $"{VerdictViewModel.Plural(Rows.Count, "host")}: {(parts.Count == 0 ? "all OK" : string.Join(", ", parts))}";
    }
}
