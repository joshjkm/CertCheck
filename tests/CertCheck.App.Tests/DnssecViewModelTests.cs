using CertCheck.App.Services;
using CertCheck.App.ViewModels;
using CertCheck.Core.Analysis;
using CertCheck.Core.Dns;
using CertCheck.Core.Dns.Dnssec;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.App.Tests;

/// <summary>
/// Tests for <see cref="DnssecViewModel"/>, the DNSSEC page, checking names in an in-memory signed DNS tree at a fixed
/// time.
/// </summary>
public sealed class DnssecViewModelTests
{
    /// <summary>The fixed time the checks validate signatures at, shared with other test classes.</summary>
    internal static readonly DateTimeOffset Now = new(2026, 11, 25, 12, 0, 0, TimeSpan.Zero);

    private readonly FakePlatformServices _platform = new();
    private readonly InMemorySettingsStore _settings = new();

    /// <summary>Gets the current test's cancellation token.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>
    /// Returns a DNSSEC check that validates through the in-memory signed network with its trust anchors, at
    /// <see cref="Now"/>.
    /// </summary>
    /// <param name="network">The signed network that answers the queries.</param>
    /// <param name="requests">Collects each request, when not <see langword="null"/>.</param>
    /// <param name="servers">
    /// The zones' own name servers, needed when the request checks each name server; without them the name servers
    /// aren't checked.
    /// </param>
    /// <returns>The check, in the form the view models take.</returns>
    internal static Func<DnssecRequest, CancellationToken, Task<DnssecResult>> Check(TestDnssecNetwork network, List<DnssecRequest>? requests = null,
        TestAuthoritativeServers? servers = null) =>
        (request, cancellationToken) =>
        {
            requests?.Add(request);
            return new DnssecChecker((_, _) => Task.FromResult<IDnssecSource>(network), servers is null ? null : _ => servers.Source(), network.Anchors,
                    serverEndpoint: servers?.Endpoint)
                .CheckAsync(request with { Now = Now, CheckServers = request.CheckServers && servers is not null }, cancellationToken);
        };

    /// <summary>Creates the view model with the given check, a DNS server history and the in-memory settings.</summary>
    private DnssecViewModel CreateViewModel(Func<DnssecRequest, CancellationToken, Task<DnssecResult>> check) =>
        new(_platform, new DnsServerHistory(_settings, () => "System resolver (192.0.2.53)"), check, _settings);

    /// <summary>Verifies that a secure answer shows the chain of trust, the signed answer and an OK verdict.</summary>
    [Fact]
    public async Task Secure_ShowsTheChainAndAnOkVerdict()
    {
        var vm = CreateViewModel(Check(TestDnssecNetwork.Standard().SignAll()));
        vm.Name = "www.example.test";

        await vm.CheckCommand.ExecuteAsync(null);

        Assert.Null(vm.ErrorMessage);
        Assert.True(vm.HasResult);
        Assert.Equal(Severity.Ok, vm.Verdict!.Severity);
        Assert.Equal("www.example.test A is DNSSEC secure", vm.Verdict.Headline);
        Assert.Equal([". (root)", "test", "example.test"], vm.Zones.Select(z => z.Title));
        Assert.All(vm.Zones, z => Assert.Equal("Secure", z.StatusText));
        Assert.Contains(vm.Zones[2].Lines, l => l.Text.StartsWith("DS ", StringComparison.Ordinal) && l.Text.Contains("matches key", StringComparison.Ordinal) && l.IsOk);
        Assert.Contains(vm.Zones[2].Lines, l => l.Text.Contains("KSK", StringComparison.Ordinal));
        var answer = Assert.Single(vm.Answer);
        Assert.Equal("www.example.test A", answer.Title);
        Assert.Contains(answer.Lines, l => l.Text == "www.example.test. 300 IN A 192.0.2.10");
        Assert.Contains("test resolver", vm.SourceText);
        Assert.Null(vm.Status);
    }

    /// <summary>Verifies that a check remembers the DNS server it used, whatever is typed in the box meanwhile.</summary>
    [Fact]
    public async Task ServerEditedWhileTheCheckRuns_TheOneUsedIsRemembered()
    {
        var check = Check(TestDnssecNetwork.Standard().SignAll());
        DnssecViewModel vm = null!;
        vm = CreateViewModel((request, ct) =>
        {
            vm.DnsServer.Text = "192.0.2.200";
            return check(request, ct);
        });
        vm.Name = "www.example.test";
        vm.DnsServer.Text = "192.0.2.53";

        await vm.CheckCommand.ExecuteAsync(null);

        Assert.True(vm.HasResult);
        Assert.Equal(["192.0.2.53"], _settings.Settings.RecentDnsServers);
    }

    /// <summary>Verifies that expired zone signatures give an error verdict that says why.</summary>
    [Fact]
    public async Task Bogus_ShowsAnErrorVerdictWithTheReason()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").Expiration = Now.AddDays(-2);
        network.SignAll();
        var vm = CreateViewModel(Check(network));
        vm.Name = "www.example.test";

        await vm.CheckCommand.ExecuteAsync(null);

        Assert.Equal(Severity.Error, vm.Verdict!.Severity);
        Assert.Equal("DNSSEC validation fails for www.example.test A", vm.Verdict.Headline);
        Assert.Contains("expired", vm.Verdict.Summary);
        Assert.Contains(vm.Findings, f => f.Finding.Code == FindingCode.DnssecBogus);
    }

    /// <summary>Verifies that a name in an unsigned zone gives an informational verdict.</summary>
    [Fact]
    public async Task Unsigned_IsInfo()
    {
        var network = new TestDnssecNetwork();
        network.Add(new TestSignedZone(".", TestKey.Ecdsa(true), TestKey.Ecdsa(false)));
        network.Add(new TestSignedZone("test", TestKey.Ecdsa(true), TestKey.Ecdsa(false)));
        network.Add(new TestSignedZone("example.test")).Add("www 300 IN A 192.0.2.10");
        var vm = CreateViewModel(Check(network.SignAll()));
        vm.Name = "www.example.test";

        await vm.CheckCommand.ExecuteAsync(null);

        Assert.Equal(Severity.Info, vm.Verdict!.Severity);
        Assert.Equal("www.example.test A isn't signed with DNSSEC", vm.Verdict.Headline);
        Assert.Equal("Not signed", vm.Zones.Single(z => z.Title == "example.test").StatusText);
    }

    /// <summary>Verifies that a name that doesn't exist shows the signed NSEC3 proof that it doesn't.</summary>
    [Fact]
    public async Task NameError_ShowsTheProof()
    {
        var vm = CreateViewModel(Check(TestDnssecNetwork.Standard(TestDenialKind.Nsec3).SignAll()));
        vm.Name = "nope.example.test";

        await vm.CheckCommand.ExecuteAsync(null);

        var proof = Assert.Single(vm.Answer);
        Assert.Equal("nope.example.test: doesn't exist (NXDOMAIN)", proof.Title);
        Assert.Contains(proof.Lines, l => l.Text.Contains(" NSEC3 ", StringComparison.Ordinal));
        Assert.Contains(proof.Lines, l => l.Text.StartsWith("RRSIG NSEC3", StringComparison.Ordinal) && l.IsOk);
    }

    /// <summary>Verifies that the selected record type and DNS server are used, and the server remembered.</summary>
    [Fact]
    public async Task TheChosenTypeAndServerAreUsed()
    {
        var requests = new List<DnssecRequest>();
        var vm = CreateViewModel(Check(TestDnssecNetwork.Standard().SignAll(), requests));
        vm.Name = "example.test";
        vm.SelectedType = vm.TypeOptions.Single(o => o.Title == "MX");
        vm.DnsServer.Text = "192.0.2.53";

        await vm.CheckCommand.ExecuteAsync(null);

        var request = Assert.Single(requests);
        Assert.Equal(RrType.MX, request.Type);
        Assert.Equal("192.0.2.53", request.Server);
        Assert.Equal("example.test MX", vm.ResultTitle);
        Assert.Contains("192.0.2.53", vm.DnsServer.Recent);
    }

    /// <summary>Verifies that opening a name and type from another page fills in the form and runs the check.</summary>
    [Fact]
    public async Task OpenAsync_FillsInAndChecks()
    {
        var vm = CreateViewModel(Check(TestDnssecNetwork.Standard().SignAll()));

        await vm.OpenAsync("example.test", RrType.DNSKEY);

        Assert.Equal("example.test", vm.Name);
        Assert.Equal("DNSKEY", vm.SelectedType.Title);
        Assert.True(vm.HasResult);
        Assert.Equal(Severity.Ok, vm.Verdict!.Severity);
    }

    /// <summary>Verifies that PTR and SRV lookups opened from another page are checked as that type.</summary>
    [Theory]
    [InlineData(RrType.PTR, "PTR")]
    [InlineData(RrType.SRV, "SRV")]
    public async Task OpenAsync_ChecksPtrAndSrv(int type, string title)
    {
        // DNS Lookup opens reverse lookups as PTR and SRV lookups as SRV; neither must turn into an A check.
        var requests = new List<DnssecRequest>();
        var vm = CreateViewModel(Check(TestDnssecNetwork.Standard().SignAll(), requests));

        await vm.OpenAsync("www.example.test", type);

        Assert.Equal(title, vm.SelectedType.Title);
        Assert.Equal(type, Assert.Single(requests).Type);
    }

    /// <summary>Verifies that the copied report has the chain of trust, the answer and the findings.</summary>
    [Fact]
    public async Task CopyReport_HasTheChainAnswerAndFindings()
    {
        var vm = CreateViewModel(Check(TestDnssecNetwork.Standard().SignAll()));
        vm.Name = "www.example.test";
        await vm.CheckCommand.ExecuteAsync(null);

        await vm.CopyReportCommand.ExecuteAsync(null);

        Assert.StartsWith("CertCheck DNSSEC check: www.example.test A", _platform.Clipboard);
        Assert.Contains("== Chain of trust ==", _platform.Clipboard);
        Assert.Contains("example.test: Secure.", _platform.Clipboard);
        Assert.Contains("== Answer ==", _platform.Clipboard);
        Assert.Contains("[Ok] www.example.test A: DNSSEC secure", _platform.Clipboard);
    }

    /// <summary>Verifies that checking each name server is on by default and turning it off is remembered.</summary>
    [Fact]
    public async Task CheckServers_IsOnByDefault_AndRemembered()
    {
        var requests = new List<DnssecRequest>();
        var vm = CreateViewModel(Check(TestDnssecNetwork.Standard().SignAll(), requests));
        Assert.True(vm.CheckServers);
        vm.Name = "www.example.test";
        vm.CheckServers = false;

        await vm.CheckCommand.ExecuteAsync(null);

        Assert.False(requests[0].CheckServers);
        Assert.False(_settings.Settings.DnssecCheckServers);
        Assert.False(CreateViewModel(Check(new TestDnssecNetwork())).CheckServers);
        Assert.False(vm.HasServers);
    }

    /// <summary>Verifies that a name server with expired signatures is an error in its card and the verdict.</summary>
    [Fact]
    public async Task ServerProblems_ShowInTheServersCardAndTheVerdict()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").Add("@ 3600 IN NS ns2.example.test.");
        network.Zone("test").Add("example.test. 3600 IN NS ns2.example.test.");
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        // ns2.example.test serves a copy of the zone whose signatures expired ten days ago.
        var stale = network.Zone("example.test").Clone();
        stale.Inception = Now.AddDays(-40);
        stale.Expiration = Now.AddDays(-10);
        stale.Sign(stale.ChildDs);
        servers.Serve("ns2.example.test", stale);
        var vm = CreateViewModel(Check(network, servers: servers));
        vm.Name = "www.example.test";

        await vm.CheckCommand.ExecuteAsync(null);

        Assert.True(vm.HasServers);
        Assert.Equal("Name servers of example.test", vm.Servers!.Title);
        Assert.Equal(2, vm.Servers.Rows.Count);
        Assert.Contains(vm.Servers.Rows, r => r.IsError && r.Text.StartsWith("ns2.example.test", StringComparison.Ordinal));
        Assert.Equal(Severity.Error, vm.Verdict!.Severity);
        Assert.Equal("DNSSEC secure, but 1 problem needs attention", vm.Verdict.Headline);
    }

    /// <summary>Verifies that an invalid name is an input error and gives no result.</summary>
    [Fact]
    public async Task InvalidName_ShowsAnError()
    {
        var vm = CreateViewModel(Check(new TestDnssecNetwork()));
        vm.Name = "bad name!";

        await vm.CheckCommand.ExecuteAsync(null);

        Assert.NotNull(vm.ErrorMessage);
        Assert.False(vm.HasResult);
    }

    /// <summary>
    /// Verifies that a name opened from another page while a check runs replaces it: the running check is cancelled and the
    /// new name is checked.
    /// </summary>
    [Fact]
    public async Task OpenAsync_WhileACheckRuns_ChecksTheNewName()
    {
        var real = Check(TestDnssecNetwork.Standard().SignAll());
        var vm = CreateViewModel(async (request, cancellationToken) =>
        {
            if (request.Name == "slow.example.test")
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            return await real(request, cancellationToken);
        });
        vm.Name = "slow.example.test";
        var running = vm.CheckCommand.ExecuteAsync(null);

        await vm.OpenAsync("www.example.test", RrType.A).WaitAsync(TimeSpan.FromSeconds(20), Ct);
        // Not when the new name is never checked: the first check then still runs.
        vm.CheckCommand.Cancel();
        await running.WaitAsync(TimeSpan.FromSeconds(20), Ct);

        Assert.Equal("www.example.test A", vm.ResultTitle);
        Assert.Null(vm.Status);
        Assert.Null(vm.ErrorMessage);
    }

    /// <summary>
    /// Verifies that when several names are opened while a check is still stopping, only the last one is checked.
    /// </summary>
    [Fact]
    public async Task OpenAsync_SeveralWhileACheckStops_ChecksOnlyTheLast()
    {
        var stopped = new TaskCompletionSource();
        var requests = new List<DnssecRequest>();
        var real = Check(TestDnssecNetwork.Standard().SignAll(), requests);
        var vm = CreateViewModel(async (request, cancellationToken) =>
        {
            if (request.Name == "slow.example.test")
            {
                await stopped.Task;
                throw new OperationCanceledException(cancellationToken);
            }

            return await real(request, cancellationToken);
        });
        vm.Name = "slow.example.test";
        var running = vm.CheckCommand.ExecuteAsync(null);

        var first = vm.OpenAsync("example.test", RrType.MX);
        var second = vm.OpenAsync("www.example.test", RrType.A);
        stopped.SetResult();
        await Task.WhenAll(running, first, second).WaitAsync(TimeSpan.FromSeconds(20), Ct);

        Assert.Equal("www.example.test", Assert.Single(requests).Name);
        Assert.Equal("www.example.test A", vm.ResultTitle);
    }

    /// <summary>Verifies that cancelling a running check says it was cancelled.</summary>
    [Fact]
    public async Task Cancel_SaysSo()
    {
        var vm = CreateViewModel(async (_, cancellationToken) =>
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            throw new InvalidOperationException();
        });
        vm.Name = "www.example.test";

        var running = vm.CheckCommand.ExecuteAsync(null);
        await Task.Delay(50, Ct);
        vm.CheckCommand.Cancel();
        await running;

        Assert.Equal("Check cancelled.", vm.Status);
    }
}
