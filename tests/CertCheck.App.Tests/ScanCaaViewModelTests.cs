using System.Text;
using CertCheck.App.Services;
using CertCheck.App.ViewModels;
using CertCheck.Core.Analysis;
using CertCheck.Core.Dns;
using CertCheck.Core.Dns.Dnssec;
using CertCheck.Core.Tests.Infrastructure;
using CertCheck.Core.Tls;

namespace CertCheck.App.Tests;

/// <summary>
/// Tests for the CAA and DNSSEC checks of <see cref="ScanViewModel"/>, and how <see cref="MainWindowViewModel"/> sets
/// up the CAA check.
/// </summary>
public sealed class ScanCaaViewModelTests
{
    private static readonly StandardPki Pki = StandardPki.Instance;
    private readonly FakePlatformServices _platform = new();
    private readonly InMemorySettingsStore _settings = new();

    /// <summary>Gets the current test's cancellation token.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>
    /// Returns a CCADB CAA identifier list that gives the standard test intermediate the CAA domain <c>ca.test</c>.
    /// </summary>
    /// <returns>The identifier list.</returns>
    internal static CaaIdentifierList Identifiers()
    {
        using var intermediate = Pki.Intermediate.ToOssl();
        return CaaIdentifierList.Parse(Encoding.UTF8.GetBytes(
            "Subject Key Identifier (Hex),Intermediate Certificate,Recognized CAA Domains\n" +
            $"{CaaIdentifierList.NormalizeKeyId(intermediate.Info.SubjectKeyIdentifier)},CertCheck Test Issuing CA,ca.test\n"), minimumRows: 1);
    }

    /// <summary>
    /// Creates the view model with the given CAA check, without probing protocol versions or checking revocation.
    /// </summary>
    private ScanViewModel CreateViewModel(Func<ChainAnalysis, CancellationToken, Task<CaaReport>>? caaCheck)
    {
        var trust = Pki.TrustStore();
        return new ScanViewModel(_platform, _settings, () => trust, new FakeDownloader(), new FakeRevocationTransport())
        {
            Timeout = TimeSpan.FromSeconds(5),
            ProbeProtocols = false,
            CheckRevocation = false,
            CaaCheck = caaCheck,
        };
    }

    /// <summary>
    /// Returns a CAA check that queries the test DNS server and identifies the issuer with <see cref="Identifiers"/>.
    /// </summary>
    /// <param name="dns">The DNS server with the CAA records.</param>
    /// <returns>The check, in the form <see cref="ScanViewModel.CaaCheck"/> takes.</returns>
    internal static Func<ChainAnalysis, CancellationToken, Task<CaaReport>> RealCheck(TestDnsServer dns) => async (analysis, cancellationToken) =>
    {
        var resolver = await DnsClientResolver.CreateAsync(new DnsResolverOptions { Server = dns.Address, Timeout = TimeSpan.FromSeconds(2) }, cancellationToken);
        return await new CaaChecker(resolver, Identifiers()).CheckAsync(analysis, cancellationToken);
    };

    /// <summary>
    /// Returns a CAA report for an issuer not in the list, with one relevant record set owned by
    /// <paramref name="owner"/>.
    /// </summary>
    private static CaaReport Report(string owner) =>
        new("Test CA", [], CaaIssuerKind.NotInList, [new CaaRelevantSet(owner, [], ["www.example.test"], null, null, [])], [], 0);

    /// <summary>
    /// Waits up to 10 seconds for <paramref name="condition"/> to become true, and fails the test otherwise.
    /// </summary>
    private static async Task WaitUntil(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (!Check())
        {
            Assert.True(DateTime.UtcNow < deadline, "Timed out waiting for the CAA check.");
            await Task.Delay(20, Ct);
        }

        // Without a UI thread the checks update the collections from the thread pool, so a read can catch one
        // mid-change.
        bool Check()
        {
            try
            {
                return condition();
            }
            catch (InvalidOperationException)
            {
                return false;
            }
        }
    }

    /// <summary>Verifies that a scan checks CAA and that a record not authorizing the issuer is a warning.</summary>
    [Fact]
    public async Task Scan_ChecksCaa_AndItsFindingsJoinTheVerdict()
    {
        using var dns = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "other-ca.test"));
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var vm = CreateViewModel(RealCheck(dns));
        vm.Target = server.Target;

        await vm.ScanCommand.ExecuteAsync(null);

        Assert.Null(vm.ErrorMessage);
        Assert.True(vm.HasCaa);
        Assert.False(vm.IsCheckingCaa);
        Assert.Null(vm.CaaStatus);
        Assert.Contains("ca.test", vm.CaaIssuer);
        var set = Assert.Single(vm.CaaSets);
        Assert.Equal("example.test", set.Owner);
        Assert.Equal(["0 issue \"other-ca.test\""], set.Records);
        Assert.Contains(vm.Findings, f => f.Finding.Code == FindingCode.CaaNotAuthorized);
        Assert.Equal(Severity.Warning, vm.Verdict!.Severity);
    }

    /// <summary>Verifies that a CAA record authorizing the issuer is an OK finding and adds no warning.</summary>
    [Fact]
    public async Task Scan_CaaAllowsTheIssuer_VerdictStaysOk()
    {
        using var dns = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "ca.test"));
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var vm = CreateViewModel(RealCheck(dns));
        vm.Target = server.Target;

        await vm.ScanCommand.ExecuteAsync(null);

        Assert.Contains(vm.Findings, f => f.Finding.Code == FindingCode.CaaAuthorized);
        Assert.DoesNotContain(vm.Findings, f => f.Severity >= Severity.Warning);
    }

    /// <summary>Verifies that without a CAA check the page has no CAA section or CAA findings.</summary>
    [Fact]
    public async Task Scan_WithoutACaaCheck_HasNoCaaSection()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var vm = CreateViewModel(null);
        vm.Target = server.Target;

        await vm.ScanCommand.ExecuteAsync(null);

        Assert.True(vm.HasResult);
        Assert.False(vm.HasCaa);
        Assert.DoesNotContain(vm.Findings, f => f.Finding.Code.ToString().StartsWith("Caa", StringComparison.Ordinal));
    }

    /// <summary>Verifies that showing a stored scan result also checks CAA for it.</summary>
    [Fact]
    public async Task ShowResult_ChecksCaaForTheStoredScan()
    {
        using var dns = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "ca.test"));
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var stored = await new TlsScanner(Pki.TrustStore()).ScanAsync(new TlsScanRequest { Target = server.Target, ProbeProtocolVersions = false }, Ct);
        var vm = CreateViewModel(RealCheck(dns));

        vm.ShowResult(server.Target, stored);
        await WaitUntil(() => vm.CaaSets.Count > 0 && !vm.IsCheckingCaa);

        Assert.Contains(vm.Findings, f => f.Finding.Code == FindingCode.CaaAuthorized);
    }

    /// <summary>Verifies that a CAA check still running when a stored result is shown can't show its result.</summary>
    [Fact]
    public async Task ShowResult_WhileAnEarlierCaaCheckRuns_TheEarlierResultIsIgnored()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var stored = await new TlsScanner(Pki.TrustStore()).ScanAsync(new TlsScanRequest { Target = server.Target, ProbeProtocolVersions = false }, Ct);
        var release = new TaskCompletionSource();
        var calls = 0;
        var vm = CreateViewModel(async (_, _) =>
        {
            if (Interlocked.Increment(ref calls) == 1)
            {
                // Ignores cancellation on purpose: only the view model's version check keeps this result off the page.
                await release.Task;
                return Report("stale.test");
            }

            return Report("current.test");
        });
        vm.Target = server.Target;

        var scan = vm.ScanCommand.ExecuteAsync(null);
        await WaitUntil(() => vm.IsCheckingCaa && Volatile.Read(ref calls) == 1);
        vm.ShowResult(server.Target, stored);
        await WaitUntil(() => vm.CaaSets.Count > 0);
        release.SetResult();
        await scan;

        Assert.Equal("current.test", Assert.Single(vm.CaaSets).Owner);
    }

    /// <summary>Verifies that cancelling during the CAA check keeps the scan result and says so.</summary>
    [Fact]
    public async Task CancelDuringCaa_KeepsTheScanResult()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var vm = CreateViewModel(async (_, cancellationToken) =>
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return Report("never.test");
        });
        vm.Target = server.Target;

        var scan = vm.ScanCommand.ExecuteAsync(null);
        await WaitUntil(() => vm.IsCheckingCaa);
        vm.ScanCommand.Cancel();
        await scan;

        Assert.True(vm.HasResult);
        Assert.Equal("CAA check cancelled.", vm.CaaStatus);
        Assert.False(vm.IsCheckingCaa);
        Assert.Empty(vm.CaaSets);
        Assert.NotEmpty(vm.Findings);
    }

    /// <summary>
    /// Verifies that when a new scan stops the CAA and DNSSEC checks of the result shown and is then cancelled itself, the
    /// result that stays on the page says they were cancelled instead of still checking.
    /// </summary>
    [Fact]
    public async Task NewScanDuringFollowUps_ThenCancelled_DoesNotLeaveThemChecking()
    {
        using var silent = new SilentServer();
        var (vm, stored) = await ShowNamedResult(null);
        vm.Timeout = TimeSpan.FromSeconds(60);
        vm.CaaCheck = async (_, cancellationToken) =>
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return Report("never.test");
        };
        vm.DnssecCheck = async (_, cancellationToken) =>
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            throw new InvalidOperationException();
        };
        vm.ShowResult("www.example.test", stored);
        Assert.True(vm.IsCheckingCaa);
        Assert.Equal("Checking…", vm.ConnectionRows.Single(r => r.Label == "DNSSEC").Value);

        var next = vm.ScanTargetAsync(silent.Target);
        await WaitUntil(() => vm.Status == "Connecting…");
        vm.ScanCommand.Cancel();
        await next.WaitAsync(TimeSpan.FromSeconds(20), Ct);

        Assert.Equal("Scan cancelled.", vm.Status);
        Assert.True(vm.HasResult);
        Assert.False(vm.IsCheckingCaa);
        Assert.Equal("CAA check cancelled.", vm.CaaStatus);
        Assert.Equal("Check cancelled", vm.ConnectionRows.Single(r => r.Label == "DNSSEC").Value);
    }

    /// <summary>Verifies that a CAA check that fails says why CAA wasn't checked, keeping the scan result.</summary>
    [Fact]
    public async Task CaaCheckFails_SaysWhy()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var vm = CreateViewModel((_, _) => throw new DnsInputException("No DNS servers are configured on this computer."));
        vm.Target = server.Target;

        await vm.ScanCommand.ExecuteAsync(null);

        Assert.True(vm.HasResult);
        Assert.Equal("CAA wasn't checked: No DNS servers are configured on this computer.", vm.CaaStatus);
    }

    /// <summary>
    /// Returns a DNSSEC check that validates a name's A records in the in-memory signed network at
    /// <see cref="DnssecViewModelTests.Now"/>.
    /// </summary>
    private static Func<DnsName, CancellationToken, Task<DnssecResult>> Dnssec(TestDnssecNetwork network) =>
        (name, cancellationToken) => new DnssecValidator(network, network.Anchors).ValidateAsync(name, RrType.A, DnssecViewModelTests.Now, cancellationToken);

    /// <summary>
    /// Shows a stored scan of a local test server as the result for www.example.test, with the given DNSSEC check.
    /// </summary>
    /// <returns>The view model and the stored result.</returns>
    private async Task<(ScanViewModel Vm, TlsScanResult Stored)> ShowNamedResult(Func<DnsName, CancellationToken, Task<DnssecResult>>? dnssec)
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var stored = await new TlsScanner(Pki.TrustStore()).ScanAsync(new TlsScanRequest { Target = server.Target, ProbeProtocolVersions = false }, Ct);
        stored = stored with { Host = "www.example.test" };
        var vm = CreateViewModel(null);
        vm.DnssecCheck = dnssec;
        vm.ShowResult("www.example.test", stored);
        return (vm, stored);
    }

    /// <summary>Verifies that a secure host name adds a DNSSEC connection line and an OK finding.</summary>
    [Fact]
    public async Task Dnssec_Secure_IsALineAndAnOkFinding()
    {
        var (vm, _) = await ShowNamedResult(Dnssec(TestDnssecNetwork.Standard().SignAll()));
        await WaitUntil(() => vm.ConnectionRows.Any(r => r.Label == "DNSSEC" && r.Value != "Checking…"));

        Assert.Equal("Secure (validated from the root)", vm.ConnectionRows.Single(r => r.Label == "DNSSEC").Value);
        Assert.Contains(vm.Findings, f => f.Finding.Code == FindingCode.DnssecSecure && f.Severity == Severity.Ok);
    }

    /// <summary>Verifies that a host name that fails DNSSEC validation makes the verdict an error.</summary>
    [Fact]
    public async Task Dnssec_Failing_IsAnError()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").Expiration = DnssecViewModelTests.Now.AddDays(-1);
        var (vm, _) = await ShowNamedResult(Dnssec(network.SignAll()));
        await WaitUntil(() => vm.ConnectionRows.Any(r => r.Label == "DNSSEC" && r.Value != "Checking…"));

        Assert.StartsWith("Validation fails: ", vm.ConnectionRows.Single(r => r.Label == "DNSSEC").Value);
        Assert.Contains(vm.Findings, f => f.Finding.Code == FindingCode.DnssecBogus);
        Assert.Equal(Severity.Error, vm.Verdict!.Severity);
    }

    /// <summary>Verifies that DNSSEC isn't checked when the target is an IP address.</summary>
    [Fact]
    public async Task Dnssec_NotForAnIpAddress()
    {
        var called = false;
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var vm = CreateViewModel(null);
        vm.DnssecCheck = (_, _) =>
        {
            called = true;
            throw new InvalidOperationException();
        };
        vm.Target = server.Target;

        await vm.ScanCommand.ExecuteAsync(null);

        Assert.False(called);
        Assert.DoesNotContain(vm.ConnectionRows, r => r.Label == "DNSSEC");
    }

    /// <summary>Verifies that the main window sets up a CAA check only when given a CCADB list source.</summary>
    [Fact]
    public void MainWindow_ChecksCaaOnlyWithTheCcadbList()
    {
        var without = new MainWindowViewModel(_platform, _settings, () => Pki.TrustStore(), new FakeDownloader(), new FakeRevocationTransport());
        var with = new MainWindowViewModel(_platform, _settings, () => Pki.TrustStore(), new FakeDownloader(), new FakeRevocationTransport(),
            caaIdentifiers: () => null);

        Assert.Null(without.Scan.CaaCheck);
        Assert.NotNull(with.Scan.CaaCheck);
    }

    /// <summary>Verifies that the engine details tooltip lists the CCADB CAA identifiers and their source.</summary>
    [Fact]
    public void MainWindow_EngineTooltipShowsTheCcadbList()
    {
        var vm = new MainWindowViewModel(_platform, _settings, () => Pki.TrustStore(), new FakeDownloader(), new FakeRevocationTransport());

        vm.ShowCaaIdentifiers(Identifiers(), "Downloaded CCADB CAA identifiers (1 CA certificates) to x.");

        Assert.Contains("CCADB CAA identifiers (1 CA certificates)\nDownloaded", vm.OpenSslDetail);
    }
}
