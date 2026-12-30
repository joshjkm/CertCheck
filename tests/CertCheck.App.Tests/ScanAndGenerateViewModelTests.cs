using System.Net;
using System.Net.Sockets;
using CertCheck.App.Services;
using CertCheck.App.ViewModels;
using CertCheck.Core.Generation;
using CertCheck.Core.Revocation;
using CertCheck.Core.Tests.Infrastructure;
using CertCheck.Core.Tls;

namespace CertCheck.App.Tests;

/// <summary>Tests for <see cref="ScanViewModel"/>, the Scan website page, against local TLS servers.</summary>
public sealed class ScanViewModelTests
{
    private static readonly StandardPki Pki = StandardPki.Instance;
    private readonly FakePlatformServices _platform = new();
    private readonly InMemorySettingsStore _settings = new();

    /// <summary>
    /// Creates the view model with a 5 second timeout and, unless given, the standard test trust store, a downloader
    /// with no responses and a fake revocation transport.
    /// </summary>
    private ScanViewModel CreateViewModel(IAiaDownloader? downloader = null, InMemoryTrustStore? trust = null, IRevocationTransport? revocation = null)
    {
        trust ??= Pki.TrustStore();
        return new ScanViewModel(_platform, _settings, () => trust, downloader ?? new FakeDownloader(), revocation ?? new FakeRevocationTransport())
        {
            Timeout = TimeSpan.FromSeconds(5),
        };
    }

    /// <summary>Verifies that a served cross-signed root and its root are shown as an alternate path.</summary>
    [Fact]
    public async Task Scan_CrossSignedRootAndItsRoot_AreLabelledAsAlternatePath()
    {
        var oldRoot = TestPki.Root("CertCheck Old Root CA");
        var crossSigned = TestPki.Intermediate(oldRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        using var trust = new InMemoryTrustStore([Pki.Root.ToOssl(), oldRoot.ToOssl()], "Test trust store");
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate, crossSigned, oldRoot]);
        var vm = CreateViewModel(trust: trust);
        vm.Target = server.Target;
        vm.ProbeProtocols = false;
        vm.CheckRevocation = false;

        await vm.ScanCommand.ExecuteAsync(null);

        Assert.Null(vm.ErrorMessage);
        // The trusted root the chain ends at is right below the intermediate it issued, ahead of the cross-signed path.
        Assert.Equal(["SERVER CERTIFICATE", "INTERMEDIATE CA", "ROOT CA · NOT SENT", "CROSS-SIGNED ROOT", "ROOT CA · CROSS-SIGNED PATH"],
            vm.ServedItems.Select(i => i.RoleLabel));
        Assert.Contains("Cross-signed by CertCheck Old Root CA", vm.ServedItems[3].Badges);
        Assert.Contains("Sent #3", vm.ServedItems[3].Badges);
        Assert.Contains("Not needed", vm.ServedItems[4].Badges);
        // "Issued by" connectors only where true: never from the trusted root to the cross-signed copy below it.
        Assert.Equal([true, true, false, true, false], vm.ServedItems.Select(i => i.ShowConnector));
        Assert.DoesNotContain(vm.Findings, f => f.Severity >= Severity.Warning);

        // Verify gets the chain as exports write it: the cross-signed copy stays, the roots don't.
        (string Leaf, string Chain)? sent = null;
        vm.SendToVerifyHandler = (leaf, chain) => sent = (leaf, chain);
        vm.SendToVerifyCommand.Execute(null);
        Assert.NotNull(sent);
        Assert.Equal(Pki.Leaf.CertPem.Trim(), sent.Value.Leaf.Trim());
        var intermediateAt = sent.Value.Chain.IndexOf(Pki.Intermediate.CertPem.Trim(), StringComparison.Ordinal);
        var copyAt = sent.Value.Chain.IndexOf(crossSigned.CertPem.Trim(), StringComparison.Ordinal);
        Assert.True(intermediateAt >= 0 && copyAt > intermediateAt, sent.Value.Chain);
        Assert.DoesNotContain(oldRoot.CertPem.Trim(), sent.Value.Chain);
    }

    /// <summary>
    /// Verifies the labels of a self-signed root whose cross-signed copy is used, and of a CA with another key.
    /// </summary>
    [Fact]
    public async Task Scan_UnusedVersionsOfAChainCa_AreLabelledByWhatTheyAre()
    {
        var oldRoot = TestPki.Root("CertCheck Old Root CA");
        var crossSigned = TestPki.Intermediate(oldRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        var rekeyed = TestPki.Intermediate(Pki.Root, "CertCheck Test Issuing CA");
        using var trust = new InMemoryTrustStore([oldRoot.ToOssl()], "Test trust store");
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate, crossSigned, Pki.Root, rekeyed]);
        var vm = CreateViewModel(trust: trust);
        vm.Target = server.Target;
        vm.ProbeProtocols = false;
        vm.CheckRevocation = false;

        await vm.ScanCommand.ExecuteAsync(null);

        Assert.Null(vm.ErrorMessage);
        Assert.Equal("ROOT CA · DIRECT PATH (NOT USED)", Assert.Single(vm.ServedItems, i => i.Fingerprint == Pki.Root.Sha256).RoleLabel);
        Assert.Equal("SAME NAME, DIFFERENT KEY (NOT USED)", Assert.Single(vm.ServedItems, i => i.Fingerprint == rekeyed.Sha256).RoleLabel);
    }

    /// <summary>
    /// Verifies that the corrected chain keeps a served cross-signed intermediate that some clients need, in the server's
    /// order.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Scan_CrossSignedIntermediateSomeClientsNeed_IsKeptInTheCorrectedChain(bool copyFirst)
    {
        var publicRoot = TestPki.Root("CertCheck Public Root CA");
        var copy = TestPki.Intermediate(publicRoot, "CertCheck Test Issuing CA", reuseKey: Pki.Intermediate.Key);
        using var trust = Pki.TrustStore();
        trust.UsePublicRoots(TestBundles.List(publicRoot));
        using var server = new TestTlsServer(Pki.Leaf, copyFirst ? [copy, Pki.Intermediate] : [Pki.Intermediate, copy]);
        var vm = CreateViewModel(trust: trust);
        vm.Target = server.Target;
        vm.ProbeProtocols = false;
        vm.CheckRevocation = false;
        await vm.ScanCommand.ExecuteAsync(null);

        string? chain = null;
        vm.SendToVerifyHandler = (_, pem) => chain = pem;
        vm.SendToVerifyCommand.Execute(null);

        Assert.NotNull(chain);
        var copyAt = chain.IndexOf(copy.CertPem.Trim(), StringComparison.Ordinal);
        var intermediateAt = chain.IndexOf(Pki.Intermediate.CertPem.Trim(), StringComparison.Ordinal);
        Assert.True(copyAt >= 0 && intermediateAt >= 0, chain);
        Assert.Equal(copyFirst, copyAt < intermediateAt);
    }

    /// <summary>Verifies that the trust store's root of a served cross-signed root is shown below it.</summary>
    [Fact]
    public async Task Scan_CrossSignedRootWhoseRootIsNotSent_ShowsThatRootBelowIt()
    {
        var oldRoot = TestPki.Root("CertCheck Old Root CA");
        var crossSigned = TestPki.Intermediate(oldRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        using var trust = new InMemoryTrustStore([Pki.Root.ToOssl(), oldRoot.ToOssl()], "Test trust store");
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate, crossSigned]);
        var vm = CreateViewModel(trust: trust);
        vm.Target = server.Target;
        vm.ProbeProtocols = false;
        vm.CheckRevocation = false;

        await vm.ScanCommand.ExecuteAsync(null);

        Assert.Null(vm.ErrorMessage);
        Assert.Equal(["SERVER CERTIFICATE", "INTERMEDIATE CA", "ROOT CA · NOT SENT", "CROSS-SIGNED ROOT", "ROOT CA · CROSS-SIGNED PATH · NOT SENT"],
            vm.ServedItems.Select(i => i.RoleLabel));
        Assert.Equal(["From this computer's trust store", "Trusted root"], vm.ServedItems[4].Badges);
        Assert.Equal([true, true, false, true, false], vm.ServedItems.Select(i => i.ShowConnector));
    }

    /// <summary>Verifies that the revocation summary marks a revoked cross-signed copy as such.</summary>
    [Fact]
    public void RevocationSummary_SaysWhenTheRevokedCertificateIsACrossSignedCopy()
    {
        var report = new RevocationReport(
        [
            new RevocationResult
            {
                Fingerprint = "AA", Name = "CertCheck Test Root CA", IsEndEntity = false, IsCrossSigned = true,
                Status = RevocationStatus.Revoked, Attempts = [],
            },
        ], DateTimeOffset.UtcNow);

        Assert.Equal("REVOKED: CertCheck Test Root CA (cross-signed copy)", RevocationLineViewModel.Summarize(report));
    }

    /// <summary>Verifies that a scan fills in the chain, connection and protocols, and remembers the target.</summary>
    [Fact]
    public async Task Scan_PopulatesResults()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var vm = CreateViewModel();
        vm.Target = server.Target;
        vm.ProbeProtocols = true;
        vm.CheckRevocation = false;

        await vm.ScanCommand.ExecuteAsync(null);

        Assert.Null(vm.ErrorMessage);
        Assert.True(vm.HasResult);
        Assert.Equal(Severity.Ok, vm.Verdict!.Severity);
        Assert.Equal(3, vm.ServedItems.Count); // Leaf, intermediate, and the root from the trust store.
        Assert.Equal("ROOT CA · NOT SENT", vm.ServedItems[2].RoleLabel);
        Assert.Equal([true, true, false], vm.ServedItems.Select(i => i.ShowConnector));
        Assert.Contains("Sent #1", vm.ServedItems[0].Badges);
        Assert.Contains(vm.ConnectionRows, r => r.Label == "Protocol" && r.Value.StartsWith("TLSv1.", StringComparison.Ordinal));
        Assert.Equal(4, vm.Protocols.Count);
        Assert.Contains(server.Target, vm.RecentTargets);
        Assert.Contains(server.Target, _settings.Settings.RecentScanTargets);
    }

    /// <summary>Verifies that a stored scan result is shown without connecting or remembering the target.</summary>
    [Fact]
    public async Task ShowResult_DisplaysAStoredScanWithoutConnecting()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var result = await new TlsScanner(Pki.TrustStore()).ScanAsync(new TlsScanRequest { Target = server.Target, ProbeProtocolVersions = false }, TestContext.Current.CancellationToken);
        // The client can finish the handshake before the server's side has counted it: wait, so the count checked
        // below holds only connections made by ShowResult.
        Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref server.HandshakesCompleted) == 1, TimeSpan.FromSeconds(10)));
        var vm = CreateViewModel();
        vm.ErrorMessage = "old error";
        vm.ShowResult("www.example.test", result);
        Assert.Equal("www.example.test", vm.Target);
        Assert.True(vm.HasResult);
        Assert.Null(vm.ErrorMessage);
        Assert.Equal(3, vm.ServedItems.Count); // Leaf, intermediate, and the root from the trust store.
        Assert.Equal(1, server.HandshakesCompleted);
        Assert.Empty(_settings.Settings.RecentScanTargets);
    }

    /// <summary>
    /// Scans the server directly, without probing protocol versions, for a result to pass to
    /// <see cref="ScanViewModel.ShowResult"/>.
    /// </summary>
    /// <returns>The scan result.</returns>
    private static Task<TlsScanResult> StoredScan(TestTlsServer server) =>
        new TlsScanner(Pki.TrustStore()).ScanAsync(new TlsScanRequest { Target = server.Target, ProbeProtocolVersions = false },
            TestContext.Current.CancellationToken);

    /// <summary>Verifies that showing a stored result during a scan cancels the scan and keeps the result.</summary>
    [Fact]
    public async Task ShowResult_WhileAScanIsRunning_CancelsItAndKeepsTheStoredResult()
    {
        using var silent = new SilentServer();
        using var good = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var stored = await StoredScan(good);
        var vm = CreateViewModel();
        vm.Timeout = TimeSpan.FromSeconds(60);
        vm.Target = silent.Target;
        vm.ProbeProtocols = false;
        vm.CheckRevocation = false;
        var run = vm.ScanCommand.ExecuteAsync(null);
        Assert.True(vm.ScanCommand.IsRunning);

        vm.ShowResult(good.Target, stored);
        // The silent host would hold the scan for a minute: it ends this soon only because it was cancelled.
        await run.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);

        Assert.Equal(good.Target, vm.Target);
        Assert.Equal(good.Target, vm.ResultTitle);
        Assert.True(vm.HasResult);
        Assert.Equal(Severity.Ok, vm.Verdict!.Severity);
        Assert.Equal(3, vm.ServedItems.Count);
        Assert.Null(vm.ErrorMessage);
        Assert.Null(vm.Status);
        Assert.Empty(vm.RecentTargets);
        Assert.Empty(_settings.Settings.RecentScanTargets);
    }

    /// <summary>Verifies that a certificate download ending after a stored result is shown changes nothing.</summary>
    [Fact]
    public async Task ShowResult_WhileMissingCertificatesDownload_IgnoresTheDownload()
    {
        using var broken = new TestTlsServer(Pki.Leaf, []);
        using var good = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var stored = await StoredScan(good);
        var downloader = new BlockingDownloader(new() { ["http://aia.test.invalid/issuing.crt"] = Pki.Intermediate.Certificate.RawData });
        var vm = CreateViewModel(downloader);
        vm.Target = broken.Target;
        vm.ProbeProtocols = false;
        vm.CheckRevocation = false;
        await vm.ScanCommand.ExecuteAsync(null);
        Assert.True(vm.CanFetchMissing);

        var fetch = vm.FetchMissingCommand.ExecuteAsync(null);
        await downloader.Started.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
        vm.ShowResult(good.Target, stored);
        downloader.Release();
        await fetch.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);

        Assert.False(vm.IsFetching);
        Assert.Null(vm.CorrectedChainPem);
        Assert.False(vm.HasCorrectedChain);
        Assert.Null(vm.Status);
        Assert.Equal(good.Target, vm.ResultTitle);
    }

    /// <summary>
    /// Verifies that a download of missing certificates can be cancelled, keeps the result shown and can be run again.
    /// </summary>
    [Fact]
    public async Task MissingCertificatesDownload_CanBeCancelled_AndRunAgain()
    {
        using var broken = new TestTlsServer(Pki.Leaf, []);
        var downloader = new BlockingDownloader(new() { ["http://aia.test.invalid/issuing.crt"] = Pki.Intermediate.Certificate.RawData });
        var vm = CreateViewModel(downloader);
        vm.ShowResult(broken.Target, await StoredScan(broken));

        var fetch = vm.FetchMissingCommand.ExecuteAsync(null);
        await downloader.Started.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
        vm.FetchMissingCancelCommand.Execute(null);
        await fetch.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);

        Assert.False(vm.IsFetching);
        Assert.Equal("Download cancelled.", vm.Status);
        Assert.True(vm.HasResult);
        Assert.False(vm.HasCorrectedChain);

        downloader.Release();
        await vm.FetchMissingCommand.ExecuteAsync(null);
        Assert.True(vm.HasCorrectedChain);
    }

    /// <summary>
    /// Verifies that cancelling after the certificates have arrived, while the chain they complete is checked, still
    /// cancels: no corrected chain is offered.
    /// </summary>
    [Fact]
    public async Task MissingCertificatesDownload_CancelledDuringTheFinalCheck_OffersNothing()
    {
        using var broken = new TestTlsServer(Pki.Leaf, []);
        ScanViewModel? vm = null;
        vm = CreateViewModel(new CancelledAtTheEndDownloader(Pki.Intermediate.Certificate.RawData, () => vm!.FetchMissingCancelCommand.Execute(null)));
        vm.ShowResult(broken.Target, await StoredScan(broken));

        await vm.FetchMissingCommand.ExecuteAsync(null);

        Assert.Equal("Download cancelled.", vm.Status);
        Assert.False(vm.HasCorrectedChain);
        Assert.False(vm.IsFetching);
    }

    /// <summary>Verifies that a certificate download ending while a new scan connects is ignored.</summary>
    [Fact]
    public async Task MissingCertificatesDownload_EndingWhileANewScanConnects_IsIgnored()
    {
        using var broken = new TestTlsServer(Pki.Leaf, []);
        using var silent = new SilentServer();
        var stored = await StoredScan(broken);
        var downloader = new BlockingDownloader(new() { ["http://aia.test.invalid/issuing.crt"] = Pki.Intermediate.Certificate.RawData });
        var vm = CreateViewModel(downloader);
        vm.Timeout = TimeSpan.FromSeconds(3);
        vm.ProbeProtocols = false;
        vm.CheckRevocation = false;
        string? sentLeaf = null;
        vm.SendToVerifyHandler = (leaf, _) => sentLeaf = leaf;
        vm.ShowResult(broken.Target, stored);
        Assert.True(vm.CanFetchMissing);

        var fetch = vm.FetchMissingCommand.ExecuteAsync(null);
        await downloader.Started.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
        vm.Target = silent.Target;
        var scan = vm.ScanCommand.ExecuteAsync(null);
        downloader.Release();
        await fetch.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);

        // The download completes the result the new scan replaces: no corrected chain for the new host.
        Assert.False(vm.IsFetching);
        Assert.False(vm.HasCorrectedChain);
        Assert.Equal("Connecting…", vm.Status);

        await scan.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
        Assert.NotNull(vm.ErrorMessage);
        Assert.Null(vm.Status);
        Assert.False(vm.HasResult);
        Assert.False(vm.HasCorrectedChain);
        vm.SendToVerifyCommand.Execute(null);
        Assert.Null(sentLeaf);
    }

    /// <summary>Verifies that a certificate download ending after a later scan failed is ignored.</summary>
    [Fact]
    public async Task MissingCertificatesDownload_EndingAfterAScanFailed_IsIgnored()
    {
        using var broken = new TestTlsServer(Pki.Leaf, []);
        var downloader = new BlockingDownloader(new() { ["http://aia.test.invalid/issuing.crt"] = Pki.Intermediate.Certificate.RawData });
        var vm = CreateViewModel(downloader);
        vm.ProbeProtocols = false;
        vm.CheckRevocation = false;
        vm.Target = broken.Target;
        await vm.ScanCommand.ExecuteAsync(null);
        Assert.True(vm.CanFetchMissing);

        var fetch = vm.FetchMissingCommand.ExecuteAsync(null);
        await downloader.Started.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
        vm.Target = ClosedPort.Target();
        await vm.ScanCommand.ExecuteAsync(null);
        Assert.NotNull(vm.ErrorMessage);
        downloader.Release();
        await fetch.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);

        // No "Install the corrected chain below" under the error, and nothing to install.
        Assert.False(vm.IsFetching);
        Assert.Null(vm.Status);
        Assert.False(vm.HasCorrectedChain);
        Assert.False(vm.HasResult);
    }

    /// <summary>Verifies that a scan remembers the target it scanned, not one typed while it ran.</summary>
    [Fact]
    public async Task Scan_RemembersTheTargetItScanned_NotWhatWasTypedMeanwhile()
    {
        var pki = RevocationPki.Instance;
        using var server = new TestTlsServer(pki.Leaf, [pki.Intermediate]);
        var revocation = new BlockingRevocationTransport(pki.HealthyTransport(out _, out _));
        var vm = CreateViewModel(trust: pki.TrustStore(), revocation: revocation);
        vm.Target = server.Target;
        vm.ServerNameOverride = "good.example.test";
        vm.ProbeProtocols = false;
        vm.CheckRevocation = true;

        var run = vm.ScanCommand.ExecuteAsync(null);
        await revocation.Started.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
        vm.Target = "typed.example.test";
        revocation.Release();
        await run.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);

        Assert.Null(vm.ErrorMessage);
        Assert.Equal([server.Target], vm.RecentTargets);
        Assert.Equal([server.Target], _settings.Settings.RecentScanTargets);
        Assert.Equal("typed.example.test", vm.Target);
    }

    /// <summary>
    /// Waits up to 20 seconds for the scan command to run a scan other than <paramref name="previous"/>, e.g. one that
    /// a command starts once the running scan has stopped.
    /// </summary>
    /// <returns>The new scan's task.</returns>
    private static async Task<Task> NextScanAsync(ScanViewModel vm, Task? previous)
    {
        for (var i = 0; i < 800; i++)
        {
            if (vm.ScanCommand.ExecutionTask is { } task && !ReferenceEquals(task, previous))
            {
                return task;
            }

            await Task.Delay(25, TestContext.Current.CancellationToken);
        }

        throw new TimeoutException("No new scan was started.");
    }

    /// <summary>Verifies that a recent target picked during a scan is scanned next, keeping the server name.</summary>
    [Fact]
    public async Task UseRecent_WhileAScanIsRunning_CancelsItThenScansTheRecentTargetWithTheServerName()
    {
        using var silent = new SilentServer();
        using var good = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var vm = CreateViewModel();
        vm.Timeout = TimeSpan.FromSeconds(60);
        vm.ProbeProtocols = false;
        vm.CheckRevocation = false;
        vm.ServerNameOverride = "www.example.test";
        vm.Target = silent.Target;
        var first = vm.ScanCommand.ExecuteAsync(null);

        vm.UseRecentCommand.Execute(good.Target);
        // The silent host would hold the scan for a minute: it ends this soon only because it was cancelled.
        await first.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
        await (await NextScanAsync(vm, first)).WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);

        Assert.Null(vm.ErrorMessage);
        Assert.Null(vm.Status);
        Assert.Equal(good.Target, vm.Target);
        Assert.Equal(good.Target, vm.ResultTitle);
        Assert.Equal("www.example.test", vm.ServerNameOverride);
        Assert.Contains(vm.ConnectionRows, r => r is { Label: "Server name (SNI)", Value: "www.example.test" });
        Assert.Equal(Severity.Ok, vm.Verdict!.Severity);
        Assert.Equal([good.Target], vm.RecentTargets);
    }

    /// <summary>Verifies that a target sent from another page during a scan cancels it and is scanned next.</summary>
    [Fact]
    public async Task ScanTarget_WhileAScanIsRunning_CancelsItThenScansTheNewTarget()
    {
        using var silent = new SilentServer();
        var closed = ClosedPort.Target();
        var vm = CreateViewModel();
        vm.Timeout = TimeSpan.FromSeconds(60);
        vm.ProbeProtocols = false;
        vm.CheckRevocation = false;
        vm.Target = silent.Target;
        var first = vm.ScanCommand.ExecuteAsync(null);

        await vm.ScanTargetAsync(closed).WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);

        Assert.True(first.IsCompleted);
        Assert.False(vm.ScanCommand.IsRunning);
        Assert.Equal(closed, vm.Target);
        Assert.NotNull(vm.ErrorMessage);
        Assert.DoesNotContain("timed out", vm.ErrorMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Null(vm.Status);
        Assert.Empty(vm.RecentTargets);
    }

    /// <summary>Verifies that a stored result shown while a requested scan waits for the running one wins.</summary>
    [Fact]
    public async Task ShowResult_WhileScanTargetWaitsForTheRunningScan_WinsOverIt()
    {
        using var silent = new SilentServer();
        using var good = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var stored = await StoredScan(good);
        var vm = CreateViewModel();
        vm.Timeout = TimeSpan.FromSeconds(60);
        vm.ProbeProtocols = false;
        vm.CheckRevocation = false;
        vm.Target = silent.Target;
        var first = vm.ScanCommand.ExecuteAsync(null);

        var pending = vm.ScanTargetAsync(ClosedPort.Target());
        vm.ShowResult(good.Target, stored);
        await pending.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);

        Assert.True(first.IsCompleted);
        Assert.False(vm.ScanCommand.IsRunning);
        Assert.Equal(good.Target, vm.Target);
        Assert.True(vm.HasResult);
        Assert.Null(vm.ErrorMessage);
        Assert.Null(vm.Status);
    }

    /// <summary>Verifies that scans after a stored result still run, are remembered and can be cancelled.</summary>
    [Fact]
    public async Task AfterShowResult_APlainScanStillScansRemembersAndCanBeCancelled()
    {
        using var good = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        using var silent = new SilentServer();
        var vm = CreateViewModel();
        vm.ProbeProtocols = false;
        vm.CheckRevocation = false;
        vm.ShowResult("stored.example.test", await StoredScan(good));

        vm.Target = good.Target;
        await vm.ScanCommand.ExecuteAsync(null);
        Assert.Null(vm.ErrorMessage);
        Assert.Null(vm.Status);
        Assert.True(vm.HasResult);
        Assert.Equal(Severity.Ok, vm.Verdict!.Severity);
        Assert.Equal([good.Target], vm.RecentTargets);

        vm.Timeout = TimeSpan.FromSeconds(60);
        vm.Target = silent.Target;
        var run = vm.ScanCommand.ExecuteAsync(null);
        vm.ScanCancelCommand.Execute(null);
        await run.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
        Assert.Equal("Scan cancelled.", vm.Status);
        Assert.Equal([good.Target], vm.RecentTargets);
    }

    /// <summary>Verifies that a server without its intermediate gets a corrected chain to copy or verify.</summary>
    [Fact]
    public async Task MisconfiguredServer_CanBeFixedAndSentToVerify()
    {
        using var server = new TestTlsServer(Pki.Leaf, []);
        var downloader = new FakeDownloader(new() { ["http://aia.test.invalid/issuing.crt"] = Pki.Intermediate.Certificate.RawData });
        var vm = CreateViewModel(downloader);
        vm.Target = server.Target;
        vm.ProbeProtocols = false;
        string? sentLeaf = null, sentChain = null;
        vm.SendToVerifyHandler = (leaf, chain) => (sentLeaf, sentChain) = (leaf, chain);

        await vm.ScanCommand.ExecuteAsync(null);
        Assert.Equal(Severity.Error, vm.Verdict!.Severity);
        Assert.True(vm.CanFetchMissing);
        Assert.True(vm.ServedItems[^1].IsMissing);

        await vm.FetchMissingCommand.ExecuteAsync(null);
        Assert.True(vm.HasCorrectedChain);
        Assert.Equal(2, PemParser.Parse(vm.CorrectedChainPem).Count);

        await vm.CopyCorrectedChainCommand.ExecuteAsync(null);
        Assert.Equal(vm.CorrectedChainPem, _platform.Clipboard);

        vm.SendToVerifyCommand.Execute(null);
        Assert.Contains("BEGIN CERTIFICATE", sentLeaf);
        Assert.Single(PemParser.Parse(sentChain));
    }

    /// <summary>Verifies that a downloaded issuer that breaks a path length limit isn't offered as the fix.</summary>
    [Fact]
    public async Task FetchedIssuerBeyondAPathLengthLimit_IsNotOfferedAsTheCorrectedChain()
    {
        // The intermediate's issuer, a new root, isn't trusted here. Its AIA address serves that root cross-signed by
        // the trusted old root with a path length limit of 0, which allows no intermediates below it, so clients that
        // build the chain through it reject it.
        var newRoot = TestPki.Root("CertCheck Fetch New Root CA");
        var oldRoot = TestPki.Root("CertCheck Fetch Old Root CA");
        var issuing = TestPki.Intermediate(newRoot, "CertCheck Fetch Issuing CA", caIssuersUrl: "http://aia.test.invalid/fetch-new-root.crt");
        var leaf = TestPki.Leaf(issuing, "fetch.example.test");
        var limitedCopy = TestPki.Intermediate(oldRoot, "CertCheck Fetch New Root CA", reuseKey: newRoot.Key, pathLength: 0);
        using var trust = new InMemoryTrustStore([oldRoot.ToOssl()], "Test trust store");
        using var server = new TestTlsServer(leaf, [issuing]);
        var downloader = new FakeDownloader(new() { ["http://aia.test.invalid/fetch-new-root.crt"] = limitedCopy.Certificate.RawData });
        var vm = CreateViewModel(downloader, trust);
        vm.Target = server.Target;
        vm.ProbeProtocols = false;
        vm.CheckRevocation = false;

        await vm.ScanCommand.ExecuteAsync(null);
        Assert.True(vm.CanFetchMissing);

        await vm.FetchMissingCommand.ExecuteAsync(null);
        Assert.False(vm.HasCorrectedChain);
        Assert.Contains("breaks a path length limit (Path length limit exceeded: CertCheck Fetch New Root CA)", vm.Status);
    }

    /// <summary>Verifies that a server that refuses the connection gives an error and no result.</summary>
    [Fact]
    public async Task UnreachableServer_ShowsError()
    {
        int port;
        using (var listener = new TcpListener(IPAddress.Loopback, 0))
        {
            listener.Start();
            port = ((IPEndPoint)listener.LocalEndpoint).Port;
        }

        var vm = CreateViewModel();
        vm.Target = $"127.0.0.1:{port}";
        vm.ProbeProtocols = false;

        await vm.ScanCommand.ExecuteAsync(null);

        Assert.False(vm.HasResult);
        Assert.NotNull(vm.ErrorMessage);
    }

    /// <summary>Verifies that revocation is checked by default and shown, and that turning it off is saved.</summary>
    [Fact]
    public async Task Scan_ChecksRevocation()
    {
        var pki = RevocationPki.Instance;
        using var server = new TestTlsServer(pki.Leaf, [pki.Intermediate]);
        var vm = CreateViewModel(trust: pki.TrustStore(), revocation: pki.HealthyTransport(out _, out _));
        Assert.True(vm.CheckRevocation); // On by default.
        vm.Target = server.Target;
        vm.ServerNameOverride = "good.example.test";
        vm.ProbeProtocols = false;

        await vm.ScanCommand.ExecuteAsync(null);

        Assert.Null(vm.ErrorMessage);
        Assert.Equal("Not revoked · OCSP", vm.ServedItems[0].Revocation!.Text);
        Assert.Equal("Not revoked · OCSP", vm.ServedItems[1].Revocation!.Text);
        Assert.Contains(vm.ConnectionRows, r => r is { Label: "Revocation", Value: "Not revoked" });
        Assert.Contains(vm.Findings, f => f.Finding.Code == FindingCode.NotRevoked);

        vm.CheckRevocation = false;
        await vm.ScanCommand.ExecuteAsync(null);
        Assert.False(_settings.Settings.CheckRevocation);
        Assert.Contains(vm.ConnectionRows, r => r is { Label: "Revocation", Value: "Not checked" });
        Assert.Null(vm.ServedItems[0].Revocation);
    }

    /// <summary>Verifies that the scan command can run only once a target is entered.</summary>
    [Fact]
    public void ScanCommand_RequiresATarget()
    {
        var vm = CreateViewModel();

        Assert.False(vm.ScanCommand.CanExecute(null));
        vm.Target = "example.com";
        Assert.True(vm.ScanCommand.CanExecute(null));
    }
}

/// <summary>Tests for <see cref="GenerateViewModel"/>, the Generate CSR page, writing to a temporary folder.</summary>
public sealed class GenerateViewModelTests : IDisposable
{
    private readonly TempFolder _temp = new();
    private readonly FakePlatformServices _platform = new();
    private readonly InMemorySettingsStore _settings = new();

    /// <summary>Creates the view model with the temporary folder as the output folder.</summary>
    private GenerateViewModel CreateViewModel()
    {
        _settings.Settings.OutputFolder = _temp.Path;
        return new GenerateViewModel(_platform, _settings);
    }

    /// <summary>Verifies that validation errors appear as the form is filled in and name the bad value.</summary>
    [Fact]
    public void Validation_IsLiveAndFriendly()
    {
        var vm = CreateViewModel();
        Assert.False(vm.IsValid);
        // Nothing is shown before the user types or clicks Generate.
        Assert.Empty(vm.ValidationErrors);
        // Generate stays enabled: clicking it says what is missing.
        Assert.True(vm.GenerateCommand.CanExecute(null));

        vm.CommonName = "www.example.com";
        vm.SubjectAlternativeNames = "example.com\nbad_host!";
        vm.Country = "USA";

        Assert.False(vm.IsValid);
        Assert.Contains(vm.ValidationErrors, e => e.Contains("bad_host!"));
        Assert.Contains(vm.ValidationErrors, e => e.Contains("Country"));
        Assert.Equal(["www.example.com", "example.com"], vm.SanPreview);
        Assert.Equal(_temp.Path, vm.FolderPreview);
        Assert.StartsWith("www.example.com_", vm.FileNamePreview);
    }

    /// <summary>Verifies that generating with an empty form shows what is missing and writes no files.</summary>
    [Fact]
    public async Task Generate_WithAnEmptyForm_ShowsWhatIsMissingAndGeneratesNothing()
    {
        var vm = CreateViewModel();

        await vm.GenerateCommand.ExecuteAsync(null);

        Assert.True(vm.ShowValidation);
        Assert.Contains(vm.ValidationErrors, e => e.StartsWith("Common Name is required", StringComparison.Ordinal));
        Assert.False(vm.HasResult);
        Assert.Empty(vm.Files);
        Assert.Null(vm.ErrorMessage);
        Assert.False(Directory.Exists(_temp.Path) && Directory.EnumerateFileSystemEntries(_temp.Path).Any());
        Assert.True(vm.GenerateCommand.CanExecute(null));
    }

    /// <summary>Verifies that an encrypted key needs a passphrase that matches its confirmation.</summary>
    [Fact]
    public void EncryptedKey_RequiresMatchingPassphrases()
    {
        var vm = CreateViewModel();
        vm.CommonName = "www.example.com";
        Assert.True(vm.IsValid);

        vm.EncryptKey = true;
        Assert.False(vm.IsValid);
        vm.KeyPassphrase = "abcd1234";
        vm.KeyPassphraseConfirm = "abcd12345";
        Assert.Contains(vm.ValidationErrors, e => e.Contains("do not match"));
        vm.KeyPassphraseConfirm = "abcd1234";
        Assert.True(vm.IsValid);
    }

    /// <summary>Verifies that generating writes the files, shows the verified CSR and remembers the choices.</summary>
    [Fact]
    public async Task Generate_WritesFilesAndShowsCsr()
    {
        var vm = CreateViewModel();
        vm.CommonName = "*.example.com";
        vm.SubjectAlternativeNames = "example.com, portal.example.com";
        vm.Organization = "My Organization Example";
        vm.Country = "US";
        vm.SelectedKeyType = vm.KeyTypes.Single(k => k.Value == KeyAlgorithm.EcdsaP256);

        await vm.GenerateCommand.ExecuteAsync(null);

        Assert.Null(vm.ErrorMessage);
        Assert.True(vm.HasResult);
        Assert.Equal(4, vm.Files.Count);
        Assert.All(vm.Files, f => Assert.True(File.Exists(f.Path)));
        Assert.Equal(_temp.Path, vm.ResultFolder);
        Assert.All(vm.Files, f => Assert.Equal(_temp.Path, Path.GetDirectoryName(f.Path)));
        Assert.StartsWith("-----BEGIN CERTIFICATE REQUEST-----", vm.CsrPem);
        Assert.Contains(vm.CsrDetails, d => d.Label == "Signature" && d.Value.Contains("verified"));
        Assert.Equal("My Organization Example", _settings.Settings.Organization);
        Assert.Equal(KeyAlgorithm.EcdsaP256, _settings.Settings.KeyAlgorithm);

        await vm.CopyCsrCommand.ExecuteAsync(null);
        Assert.Equal(vm.CsrPem, _platform.Clipboard);

        vm.NewRequestCommand.Execute(null);
        Assert.False(vm.HasResult);
        Assert.Equal("My Organization Example", vm.Organization); // Remembered fields stay.
    }

    /// <summary>
    /// Verifies that when saving fails after the key was written, the message names the key left behind, and that a new
    /// request clears the message.
    /// </summary>
    [Fact]
    public async Task Generate_ThatFailsHalfway_NamesTheKeyAndNewRequestClearsTheError()
    {
        var vm = CreateViewModel();
        vm.CommonName = "www.example.com";
        vm.SelectedKeyType = vm.KeyTypes.Single(k => k.Value == KeyAlgorithm.EcdsaP256);
        // Folders in the way of the .csr file, whichever second the generation starts in.
        for (var i = 0; i < 60; i++)
        {
            Directory.CreateDirectory(Path.Combine(_temp.Path, $"www.example.com_{CertFileNaming.Timestamp(DateTime.Now.AddSeconds(i))}.csr"));
        }

        await vm.GenerateCommand.ExecuteAsync(null);

        Assert.StartsWith("Generation failed", vm.ErrorMessage);
        Assert.Contains(Path.GetFileName(Assert.Single(Directory.GetFiles(_temp.Path, "*.key"))), vm.ErrorMessage);

        vm.NewRequestCommand.Execute(null);
        Assert.Null(vm.ErrorMessage);
    }

    /// <summary>Verifies that a clipboard or folder picker that fails is reported instead of ending the app.</summary>
    [Fact]
    public async Task ClipboardAndPickerFailures_AreReported()
    {
        var vm = CreateViewModel();
        vm.CsrPem = "csr";
        _platform.Failure = new InvalidOperationException("busy");

        await vm.CopyCsrCommand.ExecuteAsync(null);
        await vm.BrowseFolderCommand.ExecuteAsync(null);

        Assert.StartsWith("Could not copy to the clipboard", vm.Status);
        Assert.StartsWith("Could not choose a folder", vm.ErrorMessage);
        Assert.Equal(_temp.Path, vm.OutputFolder);
    }

    /// <summary>Verifies that browsing for a folder sets the output folder to the one picked.</summary>
    [Fact]
    public async Task BrowseFolder_UsesPickedFolder()
    {
        var vm = CreateViewModel();
        _platform.FolderToPick = Path.Combine(_temp.Path, "picked");

        await vm.BrowseFolderCommand.ExecuteAsync(null);

        Assert.Equal(_platform.FolderToPick, vm.OutputFolder);
    }

    /// <summary>Verifies that the organization and key type are filled in from the saved settings.</summary>
    [Fact]
    public void RemembersOrganizationFromSettings()
    {
        _settings.Settings.Organization = "Remembered Org";
        _settings.Settings.KeyAlgorithm = KeyAlgorithm.Rsa4096;

        var vm = CreateViewModel();

        Assert.Equal("Remembered Org", vm.Organization);
        Assert.Equal(KeyAlgorithm.Rsa4096, vm.SelectedKeyType.Value);
    }

    /// <summary>Deletes the temporary folder.</summary>
    public void Dispose() => _temp.Dispose();
}
