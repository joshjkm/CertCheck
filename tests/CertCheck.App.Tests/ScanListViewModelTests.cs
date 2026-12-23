using CertCheck.App.Services;
using CertCheck.App.ViewModels;
using CertCheck.Core.Tests.Infrastructure;
using CertCheck.Core.Tls;

namespace CertCheck.App.Tests;

/// <summary>Tests for <see cref="ScanListViewModel"/>, the Scan list page, against local TLS servers.</summary>
public sealed class ScanListViewModelTests
{
    private static readonly StandardPki Pki = StandardPki.Instance;
    private readonly FakePlatformServices _platform = new();
    private readonly InMemorySettingsStore _settings = new();

    /// <summary>
    /// Creates the view model with the given timeout (5 seconds by default), without probing protocol versions or
    /// checking revocation.
    /// </summary>
    private ScanListViewModel CreateViewModel(TimeSpan? timeout = null) =>
        new(_platform, _settings, () => Pki.TrustStore(), new FakeRevocationTransport())
        {
            Timeout = timeout ?? TimeSpan.FromSeconds(5),
            ProbeProtocols = false,
            CheckRevocation = false,
        };

    /// <summary>
    /// Waits up to 10 seconds for <paramref name="condition"/> to become true, and fails the test otherwise.
    /// </summary>
    private static async Task WaitUntil(Func<bool> condition)
    {
        for (var i = 0; i < 400 && !condition(); i++)
        {
            await Task.Delay(25);
        }

        Assert.True(condition(), "Timed out waiting for the condition.");
    }

    /// <summary>
    /// Creates a server certificate for x.example.test and 127.0.0.1, valid from <paramref name="from"/> to
    /// <paramref name="to"/>.
    /// </summary>
    private static TestCert Leaf(DateTimeOffset from, DateTimeOffset to) =>
        TestPki.Leaf(Pki.Intermediate, "x.example.test", ipAddresses: ["127.0.0.1"], notBefore: from, notAfter: to);

    /// <summary>Returns the row for <paramref name="target"/>.</summary>
    private static ScanListRowViewModel Row(ScanListViewModel vm, string target) => vm.Rows.Single(r => r.Target == target);

    /// <summary>Verifies that the page starts with the saved list, comments included, and the saved options.</summary>
    [Fact]
    public void Constructor_LoadsTheSavedListAndOptions()
    {
        _settings.Settings.ScanList.AddRange(["a.example.com", "# note"]);
        _settings.Settings.ScanListProbeProtocols = true;
        _settings.Settings.ScanListCheckRevocation = false;
        var vm = new ScanListViewModel(_platform, _settings, () => Pki.TrustStore(), new FakeRevocationTransport());
        Assert.Equal("a.example.com\n# note", vm.ListText);
        Assert.True(vm.ProbeProtocols);
        Assert.False(vm.CheckRevocation);
    }

    /// <summary>Verifies that saving the list stores its non-blank lines trimmed, comments included.</summary>
    [Fact]
    public void SaveList_StoresNonBlankTrimmedLines_AndComments()
    {
        var vm = CreateViewModel();
        vm.ListText = "  a.example.com \r\n\r\n# keep\nb.example.com:8443";
        vm.SaveList();
        Assert.Equal(["a.example.com", "# keep", "b.example.com:8443"], _settings.Settings.ScanList);
        Assert.True(_settings.SaveCount >= 1);
    }

    /// <summary>Verifies that editing the list updates the settings in memory, and Save list writes them.</summary>
    [Fact]
    public void EditingTheList_UpdatesTheSettingsInMemory_AndSaveListWritesThem()
    {
        var vm = CreateViewModel();
        var saves = _settings.SaveCount;
        vm.ListText = "  a.example.com \r\n\r\n# keep";
        vm.ListText += "\nb.example.com:8443";
        Assert.Equal(["a.example.com", "# keep", "b.example.com:8443"], _settings.Settings.ScanList);
        Assert.Equal(saves, _settings.SaveCount);

        vm.SaveList();
        Assert.Equal(saves + 1, _settings.SaveCount);
        Assert.Equal(["a.example.com", "# keep", "b.example.com:8443"], _settings.Settings.ScanList);
    }

    /// <summary>Verifies that Scan all is disabled while the list has only blank lines and comments.</summary>
    [Fact]
    public void ScanAll_IsDisabled_WhenNothingIsScannable()
    {
        var vm = CreateViewModel();
        foreach (var text in new[] { "", "\r\n  \t\r\n", "# only a comment\r\n" })
        {
            vm.ListText = text;
            Assert.False(vm.ScanAllCommand.CanExecute(null));
        }

        vm.ListText = "a.example.com\r\n";
        Assert.True(vm.ScanAllCommand.CanExecute(null));
    }

    /// <summary>Verifies that Scan all gives a row per distinct target, worst first, and sums up problems.</summary>
    [Fact]
    public async Task ScanAll_MixedOutcomes_FillsSortsAndSummarizesTheRows()
    {
        var now = DateTimeOffset.UtcNow;
        using var good = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        using var expired = new TestTlsServer(Leaf(now.AddDays(-40), now.AddDays(-3)), [Pki.Intermediate]);
        using var soon = new TestTlsServer(Leaf(now.AddDays(-40), now.AddDays(12)), [Pki.Intermediate]);
        using var noIntermediate = new TestTlsServer(Pki.Leaf, []);
        var closed = ClosedPort.Target();
        var vm = CreateViewModel();
        vm.ListText = $"# production\r\n{good.Target}\r\n{expired.Target}\r\n{soon.Target}\r\n{noIntermediate.Target}\r\n{closed}\r\nbad.example.com:99999\r\n{good.Target}";

        await vm.ScanAllCommand.ExecuteAsync(null);

        Assert.Equal(6, vm.Rows.Count);
        Assert.All(vm.Rows, r => Assert.NotEqual(ScanListRowState.Scanning, r.State));
        Assert.Equal([ScanListRowState.Failed, ScanListRowState.Failed], vm.Rows.Take(2).Select(r => r.State));
        Assert.Equal(new[] { "bad.example.com:99999", closed }.Order(StringComparer.OrdinalIgnoreCase), vm.Rows.Take(2).Select(r => r.Target));
        Assert.Equal(expired.Target, vm.Rows[2].Target);
        Assert.Equal(soon.Target, vm.Rows[3].Target);
        Assert.True(Row(vm, expired.Target).IsExpired);
        Assert.True(Row(vm, soon.Target).IsExpiringSoon);
        Assert.True(Row(vm, noIntermediate.Target).HasChainProblem);
        Assert.Equal(Severity.Ok, Row(vm, good.Target).Severity);
        Assert.Equal("6 hosts: 1 expired, 1 expiring within 30 days, 1 chain problem, 2 could not be scanned", vm.Summary);
        Assert.False(vm.IsBusy);
    }

    /// <summary>Verifies that Scan all scans at most six hosts at once, and cancelling stops them all.</summary>
    [Fact]
    public async Task ScanAll_RunsAtMostSixAtOnce()
    {
        var servers = Enumerable.Range(0, 8).Select(_ => new SilentServer()).ToList();
        try
        {
            var vm = CreateViewModel(TimeSpan.FromSeconds(3));
            vm.ListText = string.Join("\n", servers.Select(s => s.Target));
            var run = vm.ScanAllCommand.ExecuteAsync(null);
            await WaitUntil(() => vm.Rows.Count(r => r.State == ScanListRowState.Scanning) == 6);
            Assert.Equal(2, vm.Rows.Count(r => r.State == ScanListRowState.Queued));
            vm.ScanAllCancelCommand.Execute(null);
            await run;
            Assert.All(vm.Rows, r => Assert.Equal(ScanListRowState.Cancelled, r.State));
        }
        finally
        {
            servers.ForEach(s => s.Dispose());
        }
    }

    /// <summary>Verifies that a host that never answers times out without holding up the other rows.</summary>
    [Fact]
    public async Task ScanAll_SilentHost_TimesOutWithoutBlockingTheOthers()
    {
        using var silent = new SilentServer();
        using var good = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var vm = CreateViewModel(TimeSpan.FromSeconds(3));
        vm.ListText = $"{silent.Target}\n{good.Target}";
        var run = vm.ScanAllCommand.ExecuteAsync(null);
        await WaitUntil(() => vm.Rows.Any(r => r.Target == good.Target && r.State == ScanListRowState.Done));
        Assert.Equal(ScanListRowState.Scanning, vm.Rows.Single(r => r.Target == silent.Target).State);
        await run;
        var row = vm.Rows.Single(r => r.Target == silent.Target);
        Assert.Equal(ScanListRowState.Failed, row.State);
        Assert.Contains("timed out", row.ResultText, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Verifies that cancelling keeps the finished rows and that the list can be scanned again.</summary>
    [Fact]
    public async Task Cancel_KeepsFinishedRows_AndAScanCanFollow()
    {
        using var silent = new SilentServer();
        using var good = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var vm = CreateViewModel(TimeSpan.FromSeconds(30));
        vm.ListText = $"{silent.Target}\n{good.Target}";
        var run = vm.ScanAllCommand.ExecuteAsync(null);
        await WaitUntil(() => Row(vm, good.Target).State == ScanListRowState.Done);
        vm.ScanAllCancelCommand.Execute(null);
        await run;
        Assert.Equal(ScanListRowState.Done, Row(vm, good.Target).State);
        Assert.Equal(ScanListRowState.Cancelled, Row(vm, silent.Target).State);
        Assert.Contains("1 cancelled", vm.Summary);

        vm.Timeout = TimeSpan.FromSeconds(2);
        await vm.ScanAllCommand.ExecuteAsync(null);
        Assert.All(vm.Rows, r => Assert.True(r.State is ScanListRowState.Done or ScanListRowState.Failed));
        vm.Timeout = TimeSpan.FromSeconds(5);
        await vm.RescanCommand.ExecuteAsync(Row(vm, good.Target));
        Assert.Equal(ScanListRowState.Done, Row(vm, good.Target).State);
    }

    /// <summary>Verifies that editing and saving the list during a scan leaves the rows being scanned alone.</summary>
    [Fact]
    public async Task EditingTheListWhileScanning_DoesNotChangeRunningRows()
    {
        using var silent = new SilentServer();
        using var good = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var vm = CreateViewModel(TimeSpan.FromSeconds(3));
        vm.ListText = $"{silent.Target}\n{good.Target}";
        var run = vm.ScanAllCommand.ExecuteAsync(null);
        await WaitUntil(() => Row(vm, good.Target).State == ScanListRowState.Done);
        vm.ListText = "other.example.com";
        vm.SaveList();
        await run;
        Assert.Equal(2, vm.Rows.Count);
        Assert.Equal(["other.example.com"], _settings.Settings.ScanList);
    }

    /// <summary>Verifies that rescanning a row connects only to that row's host.</summary>
    [Fact]
    public async Task Rescan_ScansOnlyThatRow()
    {
        using var good = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        using var other = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var vm = CreateViewModel();
        vm.ListText = $"{good.Target}\n{other.Target}";
        await vm.ScanAllCommand.ExecuteAsync(null);
        await WaitUntil(() => good.HandshakesCompleted == 1 && other.HandshakesCompleted == 1);
        await vm.RescanCommand.ExecuteAsync(Row(vm, good.Target));
        await WaitUntil(() => good.HandshakesCompleted == 2);
        Assert.Equal(1, other.HandshakesCompleted);
    }

    /// <summary>Verifies that rescanning a row keeps the rows sorted and updates the summary.</summary>
    [Fact]
    public async Task Rescan_KeepsTheRowsInOrder_AndRebuildsTheSummary()
    {
        var now = DateTimeOffset.UtcNow;
        using var silent = new SilentServer();
        using var good = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        using var soon = new TestTlsServer(Leaf(now.AddDays(-40), now.AddDays(12)), [Pki.Intermediate]);
        var vm = CreateViewModel(TimeSpan.FromSeconds(60));
        vm.ListText = $"{good.Target}\n{silent.Target}\n{soon.Target}";
        var run = vm.ScanAllCommand.ExecuteAsync(null);
        await WaitUntil(() => Row(vm, good.Target).State == ScanListRowState.Done && Row(vm, soon.Target).State == ScanListRowState.Done);
        vm.ScanAllCancelCommand.Execute(null);
        await run;
        Assert.Equal([soon.Target, good.Target, silent.Target], vm.Rows.Select(r => r.Target));
        Assert.Equal("3 hosts: 1 expiring within 30 days, 1 cancelled", vm.Summary);

        // The cancelled host times out when it is scanned again, so it moves to the top, where hosts that couldn't be
        // scanned go.
        vm.Timeout = TimeSpan.FromSeconds(1);
        await vm.RescanCommand.ExecuteAsync(Row(vm, silent.Target));
        Assert.Equal([silent.Target, soon.Target, good.Target], vm.Rows.Select(r => r.Target));
        Assert.Equal(ScanListRowState.Failed, vm.Rows[0].State);
        Assert.Equal("3 hosts: 1 expiring within 30 days, 1 could not be scanned", vm.Summary);
        Assert.False(vm.IsBusy);

        vm.Timeout = TimeSpan.FromSeconds(5);
        await vm.RescanCommand.ExecuteAsync(Row(vm, good.Target));
        Assert.Equal([silent.Target, soon.Target, good.Target], vm.Rows.Select(r => r.Target));
        Assert.Equal("3 hosts: 1 expiring within 30 days, 1 could not be scanned", vm.Summary);
        Assert.False(vm.IsBusy);
    }

    /// <summary>Verifies that rescanning a row clears the status message.</summary>
    [Fact]
    public async Task Rescan_ClearsTheStatus()
    {
        using var good = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var vm = CreateViewModel();
        vm.ListText = good.Target;
        await vm.ScanAllCommand.ExecuteAsync(null);
        await vm.CopyCommand.ExecuteAsync(null);
        Assert.Equal("The table was copied to the clipboard.", vm.Status);

        var rescan = vm.RescanCommand.ExecuteAsync(Row(vm, good.Target));
        Assert.Null(vm.Status);
        await rescan;
        Assert.Null(vm.Status);
    }

    /// <summary>Verifies that Scan all saves the list and its options.</summary>
    [Fact]
    public async Task ScanAll_SavesTheListAndOptions()
    {
        using var good = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var vm = CreateViewModel();
        vm.ProbeProtocols = true;
        vm.ListText = good.Target;
        await vm.ScanAllCommand.ExecuteAsync(null);
        Assert.Equal([good.Target], _settings.Settings.ScanList);
        Assert.True(_settings.Settings.ScanListProbeProtocols);
        Assert.False(_settings.Settings.ScanListCheckRevocation);
    }

    /// <summary>Verifies that opening a row passes its stored result without connecting, if it has one.</summary>
    [Fact]
    public async Task Open_PassesTheStoredResult_WithoutConnecting()
    {
        using var good = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var vm = CreateViewModel();
        vm.ListText = $"{good.Target}\n{ClosedPort.Target()}";
        await vm.ScanAllCommand.ExecuteAsync(null);
        await WaitUntil(() => good.HandshakesCompleted == 1);
        var calls = new List<(string Target, TlsScanResult? Result)>();
        vm.OpenHandler = (t, r) => calls.Add((t, r));
        vm.OpenCommand.Execute(Row(vm, good.Target));
        vm.OpenCommand.Execute(vm.Rows.Single(r => r.State == ScanListRowState.Failed));
        Assert.Same(Row(vm, good.Target).Result, calls[0].Result);
        Assert.Null(calls[1].Result);
        Assert.Equal(1, good.HandshakesCompleted);
    }

    /// <summary>Verifies that Copy puts a tab-separated table with a header line on the clipboard.</summary>
    [Fact]
    public async Task Copy_PutsATabSeparatedTableOnTheClipboard()
    {
        using var good = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var vm = CreateViewModel();
        vm.ListText = $"{good.Target}\n{ClosedPort.Target()}";
        await vm.ScanAllCommand.ExecuteAsync(null);
        await vm.CopyCommand.ExecuteAsync(null);
        var lines = _platform.Clipboard!.Split('\n');
        Assert.Equal("Target\tResult\tExpires\tChain", lines[0]);
        Assert.Equal(3, lines.Length);
        Assert.All(lines, l => Assert.Equal(4, l.Split('\t').Length));
        Assert.Equal(vm.Rows[0].Target, lines[1].Split('\t')[0]);
        Assert.Equal("The table was copied to the clipboard.", vm.Status);
    }

    /// <summary>Verifies that opening a row shows its result on Scan website, scanning only failed rows.</summary>
    [Fact]
    public async Task MainWindow_OpeningARow_ShowsItOnScanWebsite()
    {
        using var good = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var main = new MainWindowViewModel(_platform, _settings, () => Pki.TrustStore(), new FakeDownloader(), new FakeRevocationTransport());
        Assert.Same(main.ScanList, main.NavItems[2].Page);
        Assert.Same(main.Scan, main.NavItems[1].Page);
        main.ScanList.ProbeProtocols = false;
        main.ScanList.CheckRevocation = false;
        main.ScanList.ListText = $"{good.Target}\n{ClosedPort.Target()}";
        await main.ScanList.ScanAllCommand.ExecuteAsync(null);
        await WaitUntil(() => good.HandshakesCompleted == 1);

        main.SelectedNav = main.NavItems[2];
        Assert.True(main.IsScanListPage);
        var okRow = main.ScanList.Rows.Single(r => r.State == ScanListRowState.Done);
        main.ScanList.OpenCommand.Execute(okRow);
        Assert.True(main.IsScanPage);
        Assert.Equal(okRow.Target, main.Scan.Target);
        Assert.True(main.Scan.HasResult);
        Assert.Equal(1, good.HandshakesCompleted);

        main.SelectedNav = main.NavItems[2];
        var failedRow = main.ScanList.Rows.Single(r => r.State == ScanListRowState.Failed);
        main.ScanList.OpenCommand.Execute(failedRow);
        Assert.True(main.IsScanPage);
        Assert.Equal(failedRow.Target, main.Scan.Target);
        await WaitUntil(() => main.Scan.ErrorMessage is not null);
    }

    /// <summary>Verifies that opening a failed row during a Scan website scan cancels it and scans the row.</summary>
    [Fact]
    public async Task MainWindow_OpeningAFailedRowWhileScanWebsiteIsBusy_ScansThatRow()
    {
        using var silent = new SilentServer();
        var main = new MainWindowViewModel(_platform, _settings, () => Pki.TrustStore(), new FakeDownloader(), new FakeRevocationTransport());
        main.ScanList.ProbeProtocols = false;
        main.ScanList.CheckRevocation = false;
        main.ScanList.ListText = ClosedPort.Target();
        await main.ScanList.ScanAllCommand.ExecuteAsync(null);
        var failedRow = Assert.Single(main.ScanList.Rows);
        Assert.Equal(ScanListRowState.Failed, failedRow.State);

        main.Scan.Timeout = TimeSpan.FromSeconds(60);
        main.Scan.ProbeProtocols = false;
        main.Scan.CheckRevocation = false;
        main.Scan.Target = silent.Target;
        var busy = main.Scan.ScanCommand.ExecuteAsync(null);
        Assert.True(main.Scan.ScanCommand.IsRunning);

        main.ScanList.OpenCommand.Execute(failedRow);
        Assert.True(main.IsScanPage);
        Assert.Equal(failedRow.Target, main.Scan.Target);

        // The silent host would hold its scan for a minute: it is cancelled, and the failed row's target is scanned
        // instead.
        await WaitUntil(() => main.Scan.ErrorMessage is not null && !main.Scan.ScanCommand.IsRunning);
        Assert.True(busy.IsCompleted);
        Assert.Equal(failedRow.Target, main.Scan.Target);
        Assert.DoesNotContain("timed out", main.Scan.ErrorMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Null(main.Scan.Status);
        Assert.Empty(main.Scan.RecentTargets);
    }

    /// <summary>Verifies that scanning one row again can be cancelled, which marks the row and frees the page.</summary>
    [Fact]
    public async Task Rescan_CanBeCancelled()
    {
        using var silent = new SilentServer();
        var vm = CreateViewModel(TimeSpan.FromMilliseconds(300));
        vm.ListText = silent.Target;
        await vm.ScanAllCommand.ExecuteAsync(null);
        Assert.False(vm.CancelCommand.CanExecute(null));

        vm.Timeout = TimeSpan.FromSeconds(60);
        var rescan = vm.RescanCommand.ExecuteAsync(Row(vm, silent.Target));
        Assert.True(vm.CancelCommand.CanExecute(null));
        vm.CancelCommand.Execute(null);
        await rescan.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);

        Assert.Equal(ScanListRowState.Cancelled, Row(vm, silent.Target).State);
        Assert.False(vm.IsBusy);
        Assert.True(vm.ScanAllCommand.CanExecute(null));
    }
}
