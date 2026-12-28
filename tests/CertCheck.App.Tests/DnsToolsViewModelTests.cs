using CertCheck.App.Services;
using CertCheck.App.ViewModels;
using CertCheck.Core.Dns;
using CertCheck.Core.Dns.Dnssec;
using CertCheck.Core.Revocation;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.App.Tests;

/// <summary>
/// Tests for the DNS tool pages (<see cref="DnsLookupViewModel"/>, <see cref="EmailViewModel"/> and
/// <see cref="RedirectCheckViewModel"/>), their shared <see cref="DnsServerHistory"/>, and how
/// <see cref="MainWindowViewModel"/> links them, against a local test DNS server.
/// </summary>
public sealed class DnsToolsViewModelTests : IDisposable
{
    private static readonly StandardPki Pki = StandardPki.Instance;
    private readonly FakePlatformServices _platform = new();
    private readonly InMemorySettingsStore _settings = new();
    /// <summary>A local DNS server for example.test with web, mail, SPF and DMARC records.</summary>
    private readonly TestDnsServer _dns = new(new TestZone()
        .A("www.example.test", "127.0.0.1")
        .A("example.test", "127.0.0.1")
        .Mx("example.test", 10, "mail.example.test")
        .A("mail.example.test", "192.0.2.25")
        .Txt("example.test", "v=spf1 mx -all")
        .Txt("_dmarc.example.test", "v=DMARC1; p=reject; rua=mailto:dmarc@example.test"));

    /// <summary>Stops the test DNS server.</summary>
    public void Dispose() => _dns.Dispose();

    /// <summary>
    /// Returns a DNS server history kept in the in-memory settings, with a made-up system resolver as its placeholder.
    /// </summary>
    private DnsServerHistory History() => new(_settings, () => "System resolver (192.0.2.53)");

    /// <summary>Verifies that a lookup shows a response per common type and remembers the trimmed server.</summary>
    [Fact]
    public async Task DnsLookup_ShowsResponsesAndRemembersTheServer()
    {
        var history = History();
        var vm = new DnsLookupViewModel(_platform, history) { Name = "example.test" };
        vm.DnsServer.Text = $" {_dns.Address} ";
        Assert.Equal("System resolver (192.0.2.53)", vm.DnsServer.Placeholder);
        Assert.Equal("Common records", vm.SelectedType.Title);

        await vm.LookupCommand.ExecuteAsync(null);

        Assert.Null(vm.ErrorMessage);
        Assert.True(vm.HasResult);
        Assert.Equal(DnsLookup.CommonTypes.Count, vm.Responses.Count);
        var mx = vm.Responses.Single(r => r.Title == "MX");
        Assert.True(mx.IsOk);
        Assert.Equal("10 mail.example.test.", mx.Sections[0].Rows[0].Data);
        Assert.Contains(_dns.Address, mx.MetaText);
        Assert.True(vm.Responses.Single(r => r.Title == "CAA").IsInfo);
        Assert.Contains(vm.Findings, f => f.Title == "MX: 1 record");
        Assert.Equal([_dns.Address], _settings.Settings.RecentDnsServers);
        Assert.Equal(1, _settings.SaveCount);

        await vm.CopyResultsCommand.ExecuteAsync(null);
        Assert.Contains(";; ANSWER SECTION:", _platform.Clipboard);
    }

    /// <summary>Verifies that an IP address is looked up as PTR and a chosen type is the only one queried.</summary>
    [Fact]
    public async Task DnsLookup_ReverseLookupAndSingleType()
    {
        _dns.Zone.Ptr("25.2.0.192.in-addr.arpa", "mail.example.test");
        var vm = new DnsLookupViewModel(_platform, History()) { Name = "192.0.2.25" };
        vm.DnsServer.Text = _dns.Address;
        await vm.LookupCommand.ExecuteAsync(null);
        var ptr = Assert.Single(vm.Responses);
        Assert.Equal("PTR", ptr.Title);
        Assert.Equal("192.0.2.25 (25.2.0.192.in-addr.arpa)", vm.ResultTitle);

        vm.Name = "www.example.test";
        vm.SelectedType = vm.TypeOptions.Single(t => t.Title == "A");
        await vm.LookupCommand.ExecuteAsync(null);
        Assert.Equal("A", Assert.Single(vm.Responses).Title);
        Assert.Equal(Severity.Ok, vm.Verdict!.Severity);
    }

    /// <summary>Verifies that bad server addresses are input errors and a silent server is an error verdict.</summary>
    [Fact]
    public async Task DnsLookup_InvalidInputAndUnreachableServers()
    {
        var vm = new DnsLookupViewModel(_platform, History()) { Name = "example.test", Timeout = TimeSpan.FromMilliseconds(300) };
        vm.DnsServer.Text = "8.8";
        await vm.LookupCommand.ExecuteAsync(null);
        Assert.Contains("not a valid IP address", vm.ErrorMessage);
        Assert.False(vm.HasResult);

        vm.DnsServer.Text = "has space";
        await vm.LookupCommand.ExecuteAsync(null);
        Assert.Contains("not a valid DNS server", vm.ErrorMessage);

        _dns.Silent = true;
        vm.DnsServer.Text = _dns.Address;
        vm.SelectedType = vm.TypeOptions.Single(t => t.Title == "A");
        await vm.LookupCommand.ExecuteAsync(null);
        Assert.Null(vm.ErrorMessage);
        Assert.Equal(Severity.Error, vm.Verdict!.Severity);
        Assert.True(vm.Responses[0].IsError);
        Assert.Empty(_settings.Settings.RecentDnsServers); // Never answered, so not remembered.
    }

    /// <summary>
    /// Returns a DNSSEC check that records each request in <paramref name="requests"/> (under a lock, as checks may run
    /// concurrently) and answers with <paramref name="status"/>: <see cref="DnssecStatus.Bogus"/> comes with an
    /// expired-signature error finding, any other status with a secure one.
    /// </summary>
    private static Func<DnssecRequest, CancellationToken, Task<DnssecResult>> FakeDnssec(DnssecStatus status, List<DnssecRequest> requests) =>
        (request, _) =>
        {
            lock (requests)
            {
                requests.Add(request);
            }

            var name = DnsName.Parse(request.Name);
            var finding = status == DnssecStatus.Bogus
                ? new Finding(Severity.Error, FindingCode.DnssecBogus, $"{name} {RrType.Name(request.Type)}: DNSSEC validation fails", "The signature expired.")
                : new Finding(Severity.Ok, FindingCode.DnssecSecure, "secure", "ok");
            return Task.FromResult(new DnssecResult
            {
                Name = name, Type = request.Type, Status = status, Reason = status == DnssecStatus.Bogus ? "the signature expired" : "validated", Source = "test",
                Findings = [finding],
            });
        };

    /// <summary>Verifies that with DNSSEC requested, each answer is validated through the chosen server.</summary>
    [Fact]
    public async Task DnsLookup_WithDnssec_ValidatesEachAnswer()
    {
        var requests = new List<DnssecRequest>();
        var vm = new DnsLookupViewModel(_platform, History(), dnssecCheck: FakeDnssec(DnssecStatus.Secure, requests))
        {
            Name = "www.example.test", RequestDnsSec = true,
        };
        vm.SelectedType = vm.TypeOptions.Single(t => t.Title == "A");
        vm.DnsServer.Text = _dns.Address;

        await vm.LookupCommand.ExecuteAsync(null);

        var request = Assert.Single(requests);
        Assert.Equal(RrType.A, request.Type);
        Assert.Equal(_dns.Address, request.Server);
        Assert.False(request.FallBackToAuthoritative);
        Assert.Equal("DNSSEC: secure (validated by CertCheck from the root)", vm.Responses[0].DnssecText);
        Assert.True(vm.Responses[0].DnssecIsOk);
        Assert.Single(vm.Findings, f => f.Finding.Code == FindingCode.DnssecSecure);
    }

    /// <summary>Verifies that an answer failing DNSSEC validation is an error, with the reason shown.</summary>
    [Fact]
    public async Task DnsLookup_DnssecFailure_IsAnError()
    {
        var vm = new DnsLookupViewModel(_platform, History(), dnssecCheck: FakeDnssec(DnssecStatus.Bogus, []))
        {
            Name = "www.example.test", RequestDnsSec = true,
        };
        vm.SelectedType = vm.TypeOptions.Single(t => t.Title == "A");
        vm.DnsServer.Text = _dns.Address;

        await vm.LookupCommand.ExecuteAsync(null);

        Assert.True(vm.Responses[0].DnssecIsError);
        Assert.Contains("The signature expired.", vm.Responses[0].DnssecText);
        Assert.Equal(Severity.Error, vm.Verdict!.Severity);

        // The copied text says so too.
        await vm.CopyResultsCommand.ExecuteAsync(null);
        Assert.Contains($"[Error] {vm.Findings[0].Title}", _platform.Clipboard);
    }

    /// <summary>Verifies that answers aren't DNSSEC validated without the option or with recursion off.</summary>
    [Fact]
    public async Task DnsLookup_WithoutDnssecOrRecursion_DoesntValidate()
    {
        var requests = new List<DnssecRequest>();
        var vm = new DnsLookupViewModel(_platform, History(), dnssecCheck: FakeDnssec(DnssecStatus.Secure, requests)) { Name = "www.example.test" };
        vm.SelectedType = vm.TypeOptions.Single(t => t.Title == "A");
        vm.DnsServer.Text = _dns.Address;

        await vm.LookupCommand.ExecuteAsync(null);
        vm.RequestDnsSec = true;
        vm.Recursion = false;
        await vm.LookupCommand.ExecuteAsync(null);

        Assert.Empty(requests);
        Assert.False(vm.Responses[0].HasDnssec);
    }

    /// <summary>Verifies that opening a lookup in DNSSEC checks its name, type and server on that page.</summary>
    [Fact]
    public async Task DnsLookup_OpenInDnssec_GoesToTheDnssecPage()
    {
        var requests = new List<DnssecRequest>();
        var vm = new MainWindowViewModel(_platform, _settings, () => Pki.TrustStore(), new FakeDownloader(), new FakeRevocationTransport(),
            dnsHistory: History(), dnssecCheck: FakeDnssec(DnssecStatus.Secure, requests));
        vm.Dns.Name = "www.example.test";
        vm.Dns.SelectedType = vm.Dns.TypeOptions.Single(t => t.Title == "MX");
        vm.Dns.DnsServer.Text = _dns.Address;
        await vm.Dns.LookupCommand.ExecuteAsync(null);

        vm.Dns.OpenDnssecCommand.Execute(null);
        await vm.Dnssec.CheckCommand.ExecutionTask!;

        Assert.True(vm.IsDnssecPage);
        Assert.Equal("www.example.test", vm.Dnssec.Name);
        Assert.Equal("MX", vm.Dnssec.SelectedType.Title);
        Assert.Equal(_dns.Address, vm.Dnssec.DnsServer.Text);
        Assert.Equal(RrType.MX, Assert.Single(requests).Type);
    }

    /// <summary>Verifies that opening a lookup in DNSSEC uses the type it queried, not the one selected now.</summary>
    [Fact]
    public async Task DnsLookup_OpenInDnssec_UsesTheTypeTheLookupQueried()
    {
        _dns.Zone.Ptr("25.2.0.192.in-addr.arpa", "mail.example.test");
        var requests = new List<DnssecRequest>();
        var vm = new MainWindowViewModel(_platform, _settings, () => Pki.TrustStore(), new FakeDownloader(), new FakeRevocationTransport(),
            dnsHistory: History(), dnssecCheck: FakeDnssec(DnssecStatus.Secure, requests));
        vm.Dns.DnsServer.Text = _dns.Address;

        // A reverse lookup queries PTR whatever the type list says ("Common records" here).
        vm.Dns.Name = "192.0.2.25";
        await vm.Dns.LookupCommand.ExecuteAsync(null);
        vm.Dns.OpenDnssecCommand.Execute(null);
        await vm.Dnssec.CheckCommand.ExecutionTask!;
        Assert.Equal("25.2.0.192.in-addr.arpa", vm.Dnssec.Name);
        Assert.Equal("PTR", vm.Dnssec.SelectedType.Title);
        Assert.Equal(RrType.PTR, requests[^1].Type);

        // The type that was looked up is used, not the one chosen in the list afterwards.
        vm.Dns.Name = "example.test";
        vm.Dns.SelectedType = vm.Dns.TypeOptions.Single(t => t.Title == "MX");
        await vm.Dns.LookupCommand.ExecuteAsync(null);
        vm.Dns.SelectedType = vm.Dns.TypeOptions.Single(t => t.Title == "A");
        vm.Dns.OpenDnssecCommand.Execute(null);
        await vm.Dnssec.CheckCommand.ExecutionTask!;
        Assert.Equal("MX", vm.Dnssec.SelectedType.Title);
        Assert.Equal(RrType.MX, requests[^1].Type);

        // A lookup of several types ("Common records") opens as A.
        vm.Dns.SelectedType = vm.Dns.TypeOptions[0];
        await vm.Dns.LookupCommand.ExecuteAsync(null);
        vm.Dns.SelectedType = vm.Dns.TypeOptions.Single(t => t.Title == "TXT");
        vm.Dns.OpenDnssecCommand.Execute(null);
        await vm.Dnssec.CheckCommand.ExecutionTask!;
        Assert.Equal("A", vm.Dnssec.SelectedType.Title);
        Assert.Equal(RrType.A, requests[^1].Type);
        Assert.Equal(3, requests.Count);
    }

    /// <summary>
    /// Returns a resolver factory that, once it has created a resolver, runs <paramref name="edit"/>: what the user
    /// changes on the page while the check runs.
    /// </summary>
    private static DnsResolverFactory EditedMeanwhile(Action edit) => async (options, ct) =>
    {
        var resolver = await DnsClientResolver.CreateAsync(options, ct);
        edit();
        return resolver;
    };

    /// <summary>
    /// Verifies that a lookup validates DNSSEC through the server it queried and remembers that one, whatever is typed in
    /// the box or changed in the options meanwhile.
    /// </summary>
    [Fact]
    public async Task DnsLookup_EditedWhileItRuns_KeepsWhatItStartedWith()
    {
        var requests = new List<DnssecRequest>();
        DnsLookupViewModel vm = null!;
        vm = new DnsLookupViewModel(_platform, History(), EditedMeanwhile(() =>
        {
            vm.DnsServer.Text = "192.0.2.200";
            vm.Name = "example.test";
            vm.SelectedType = vm.TypeOptions.Single(t => t.Title == "MX");
            vm.RequestDnsSec = false;
            vm.Recursion = false;
            vm.CompareWithSystem = true;
        }), FakeDnssec(DnssecStatus.Secure, requests)) { Name = "www.example.test", RequestDnsSec = true };
        vm.SelectedType = vm.TypeOptions.Single(t => t.Title == "A");
        vm.DnsServer.Text = _dns.Address;

        await vm.LookupCommand.ExecuteAsync(null);

        Assert.Null(vm.ErrorMessage);
        Assert.Equal("www.example.test", vm.ResultTitle);
        Assert.Equal("A", Assert.Single(vm.Responses).Title);
        var request = Assert.Single(requests);
        Assert.Equal(("www.example.test", _dns.Address), (request.Name, request.Server));
        Assert.Equal([_dns.Address], _settings.Settings.RecentDnsServers);
    }

    /// <summary>
    /// Verifies that an e-mail check uses the domain and DNS server it started with for every part, and remembers that
    /// server, whatever is typed meanwhile.
    /// </summary>
    [Fact]
    public async Task Email_EditedWhileItRuns_KeepsWhatItStartedWith()
    {
        var network = TestDnssecNetwork.Standard().SignAll();
        string? dnssecServer = null;
        EmailViewModel vm = null!;
        vm = new EmailViewModel(_platform, History(), () => Pki.TrustStore(), EditedMeanwhile(() =>
        {
            vm.DnsServer.Text = "192.0.2.200";
            vm.Domain = "other.test";
        }))
        {
            Domain = "example.test",
            CheckMailServerTls = false,
            CheckSubmissionPorts = false,
            DnssecFactory = (options, _) =>
            {
                dnssecServer = options.Server;
                return Task.FromResult(new DnssecValidator(network, network.Anchors));
            },
        };
        vm.DnsServer.Text = _dns.Address;

        await vm.CheckCommand.ExecuteAsync(null);

        Assert.Null(vm.ErrorMessage);
        Assert.Equal(_dns.Address, dnssecServer);
        Assert.NotEqual(0, _dns.QueryCount("example.test", DnsRecordType.MX));
        Assert.Equal(0, _dns.QueryCount("other.test", DnsRecordType.MX));
        Assert.Equal([_dns.Address], _settings.Settings.RecentDnsServers);
    }

    /// <summary>
    /// Verifies that a redirect check uses the URL and DNS server it started with, and remembers that server, whatever is
    /// typed meanwhile.
    /// </summary>
    [Fact]
    public async Task RedirectCheck_EditedWhileItRuns_KeepsWhatItStartedWith()
    {
        using var http = new TestHttpServer().Map("/", TestHttpResponse.Ok());
        RedirectCheckViewModel vm = null!;
        vm = new RedirectCheckViewModel(_platform, History(), () => Pki.TrustStore(), EditedMeanwhile(() =>
        {
            vm.DnsServer.Text = "192.0.2.200";
            vm.Url = http.Url("www.example.test", "/other");
        })) { Url = http.Url("www.example.test") };
        vm.DnsServer.Text = _dns.Address;

        await vm.CheckCommand.ExecuteAsync(null);

        Assert.Null(vm.ErrorMessage);
        Assert.Equal("/", Assert.Single(http.Requests).Target);
        Assert.Equal([_dns.Address], _settings.Settings.RecentDnsServers);
    }

    /// <summary>Verifies that comparing with the system resolver warns when the two servers' answers differ.</summary>
    [Fact]
    public async Task DnsLookup_ComparesWithAnotherResolver()
    {
        using var other = new TestDnsServer(new TestZone().A("www.example.test", "192.0.2.99"));
        DnsResolverFactory factory = (options, ct) =>
            DnsClientResolver.CreateAsync(options.Server is null ? options with { Server = other.Address } : options, ct);
        var vm = new DnsLookupViewModel(_platform, History(), factory) { Name = "www.example.test", CompareWithSystem = true };
        vm.SelectedType = vm.TypeOptions.Single(t => t.Title == "A");
        vm.DnsServer.Text = _dns.Address;
        Assert.True(vm.DnsServer.IsCustom);

        await vm.LookupCommand.ExecuteAsync(null);
        Assert.Equal(2, vm.Responses.Count);
        Assert.True(vm.Responses[1].HasServerLabel);
        Assert.Contains(vm.Findings, f => f.Finding.Code == FindingCode.DnsAnswersDiffer);
        Assert.Equal(Severity.Warning, vm.Verdict!.Severity);
    }

    /// <summary>
    /// Verifies that the verdict claims the same answers only when the comparison server gave them, not when it was silent.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DnsLookup_ClaimsTheSameAnswersOnlyWhenBothServersAnswered(bool silent)
    {
        using var other = new TestDnsServer(new TestZone().A("www.example.test", "127.0.0.1")) { Silent = silent };
        DnsResolverFactory factory = (options, ct) =>
            DnsClientResolver.CreateAsync(options.Server is null ? options with { Server = other.Address } : options, ct);
        var vm = new DnsLookupViewModel(_platform, History(), factory) { Name = "www.example.test", CompareWithSystem = true };
        vm.Timeout = silent ? TimeSpan.FromMilliseconds(300) : vm.Timeout;
        vm.SelectedType = vm.TypeOptions.Single(t => t.Title == "A");
        vm.DnsServer.Text = _dns.Address;

        await vm.LookupCommand.ExecuteAsync(null);

        Assert.Equal(silent ? Severity.Warning : Severity.Ok, vm.Verdict!.Severity);
        Assert.Equal(!silent, vm.Verdict.Summary.Contains("same answers"));
        Assert.Equal(silent, vm.Verdict.Headline.StartsWith("No answer from ", StringComparison.Ordinal));
    }

    /// <summary>
    /// Verifies that a hop whose connection to the Connect to server failed is still scanned on that server, not on the one in
    /// DNS.
    /// </summary>
    [Fact]
    public async Task RedirectCheck_ScansTheConnectToServer_WhenTheConnectionFailed()
    {
        var target = ClosedPort.Target();
        var vm = new RedirectCheckViewModel(_platform, History(), () => Pki.TrustStore())
        {
            Url = $"https://www.example.test:{target.Split(':')[1]}/", ConnectTo = "127.0.0.1",
        };
        (string Target, string? Sni)? scanned = null;
        vm.ScanHandler = (address, sni) => scanned = (address, sni);
        await vm.CheckCommand.ExecuteAsync(null);

        vm.ScanHopCommand.Execute(Assert.Single(vm.Hops));

        Assert.Equal((target, "www.example.test"), scanned);
    }

    /// <summary>Verifies that with DNSSEC validation available, the Email page adds DNSSEC and DANE cards.</summary>
    [Fact]
    public async Task Email_WithDnssec_ShowsTheDnssecCard()
    {
        var network = TestDnssecNetwork.Standard().SignAll();
        var vm = new EmailViewModel(_platform, History(), () => Pki.TrustStore())
        {
            Domain = "example.test",
            CheckMailServerTls = false,
            CheckSubmissionPorts = false,
            DnssecFactory = (_, _) => Task.FromResult(new DnssecValidator(network, network.Anchors)),
        };
        vm.DnsServer.Text = _dns.Address;

        await vm.CheckCommand.ExecuteAsync(null);

        Assert.Equal(["MX", "SPF", "DKIM", "DNSSEC"], vm.LeftSections.Select(s => s.Title));
        Assert.Equal(["DMARC", "MTA-STS", "TLS-RPT", "DANE"], vm.RightSections.Select(s => s.Title));
        Assert.Equal("Secure", vm.LeftSections[3].Summary);
        Assert.Equal("Not in use", vm.RightSections[3].Summary);
    }

    /// <summary>Verifies that an e-mail check fills both columns of cards and copies the report.</summary>
    [Fact]
    public async Task Email_FillsBothColumnsAndCopiesTheReport()
    {
        var vm = new EmailViewModel(_platform, History(), () => Pki.TrustStore())
        {
            Domain = "postmaster@example.test",
            Selectors = "missing",
            // The MX address is in TEST-NET: don't wait out real connect timeouts.
            CheckMailServerTls = false,
            CheckSubmissionPorts = false,
        };
        vm.DnsServer.Text = _dns.Address;
        await vm.CheckCommand.ExecuteAsync(null);

        Assert.Null(vm.ErrorMessage);
        Assert.True(vm.HasResult);
        Assert.Equal(["MX", "SPF", "DKIM"], vm.LeftSections.Select(s => s.Title));
        Assert.Equal(["DMARC", "MTA-STS", "TLS-RPT"], vm.RightSections.Select(s => s.Title));
        var dkim = vm.LeftSections[2];
        Assert.True(dkim.IsError);
        Assert.Contains(dkim.Findings, f => f.Finding.Code == FindingCode.DkimNotFound);
        Assert.True(vm.LeftSections[1].HasTree);
        Assert.Equal(Severity.Error, vm.Verdict!.Severity);
        Assert.Equal(vm.Findings.Count, vm.LeftSections.Concat(vm.RightSections).Sum(s => s.Findings.Count));
        Assert.Equal([_dns.Address], _settings.Settings.RecentDnsServers);

        await vm.CopyReportCommand.ExecuteAsync(null);
        Assert.Contains("== DKIM: Not found ==", _platform.Clipboard);
    }

    /// <summary>Verifies that a domain with spaces is an input error and gives no result.</summary>
    [Fact]
    public async Task Email_InvalidDomain()
    {
        var vm = new EmailViewModel(_platform, History(), () => Pki.TrustStore()) { Domain = "not a domain" };
        vm.DnsServer.Text = _dns.Address;
        await vm.CheckCommand.ExecuteAsync(null);
        Assert.Contains("aren't allowed in a DNS name", vm.ErrorMessage);
        Assert.False(vm.HasResult);
    }

    /// <summary>Verifies that a redirect check shows each request as a hop and can scan an HTTPS hop server.</summary>
    [Fact]
    public async Task RedirectCheck_ShowsHopsAndOpensServersInTheScanPage()
    {
        using var https = new TestHttpServer(Pki.Leaf, [Pki.Intermediate]).Map("/", TestHttpResponse.Ok());
        using var http = new TestHttpServer().Map("/", TestHttpResponse.Redirect(308, https.Url("www.example.test")));
        var vm = new RedirectCheckViewModel(_platform, History(), () => Pki.TrustStore())
        {
            Url = http.Url("www.example.test"),
            ConnectTo = "127.0.0.1",
            ExpectedUrl = https.Url("www.example.test"),
        };
        vm.DnsServer.Text = _dns.Address;
        (string Target, string? Sni)? scanned = null;
        vm.ScanHandler = (target, sni) => scanned = (target, sni);

        await vm.CheckCommand.ExecuteAsync(null);

        Assert.Null(vm.ErrorMessage);
        Assert.Equal(2, vm.Hops.Count);
        var first = vm.Hops[0];
        Assert.Equal("308 Permanent Redirect", first.StatusSeverity.Text);
        Assert.True(first.ShowConnector);
        Assert.False(vm.Hops[1].ShowConnector);
        Assert.Contains("DNS bypassed", first.ConnectionText);
        Assert.StartsWith("REQUEST 1 · HTTP · REDIRECT", first.RoleLabel);
        var second = vm.Hops[1];
        Assert.True(second.IsHttps);
        Assert.StartsWith("TLSv1.", second.TlsText);
        Assert.StartsWith("www.example.test · Valid until", second.CertificateText);
        Assert.Contains(vm.SummaryRows, r => r.Label == "Redirects" && r.Value == "1");
        Assert.Equal(Severity.Ok, vm.Verdict!.Severity);
        Assert.Equal("The redirect is set up correctly", vm.Verdict.Headline);

        vm.ScanHopCommand.Execute(second);
        Assert.Equal(($"127.0.0.1:{https.Port}", "www.example.test"), scanned);

        await vm.CopyReportCommand.ExecuteAsync(null);
        Assert.Contains("308 Permanent Redirect", _platform.Clipboard);
        // DNS was bypassed for every request, so the DNS server wasn't used and isn't remembered.
        Assert.Empty(_settings.Settings.RecentDnsServers);
    }

    /// <summary>Verifies that the redirect check remembers the DNS server only once it has answered.</summary>
    [Fact]
    public async Task RedirectCheck_RemembersTheDnsServerOnlyWhenItAnswered()
    {
        using var http = new TestHttpServer().Map("/", TestHttpResponse.Ok());
        DnsResolverFactory quick = (options, ct) => DnsClientResolver.CreateAsync(options with { Timeout = TimeSpan.FromMilliseconds(300) }, ct);
        var vm = new RedirectCheckViewModel(_platform, History(), () => Pki.TrustStore(), quick) { Url = http.Url("www.example.test") };
        vm.DnsServer.Text = _dns.Address;

        _dns.Silent = true;
        await vm.CheckCommand.ExecuteAsync(null);
        Assert.Null(vm.ErrorMessage);
        Assert.NotNull(Assert.Single(vm.Hops).Hop.Error);
        Assert.Empty(_settings.Settings.RecentDnsServers); // Never answered, so not remembered.

        _dns.Silent = false;
        await vm.CheckCommand.ExecuteAsync(null);
        Assert.Null(vm.ErrorMessage);
        Assert.NotNull(Assert.Single(vm.Hops).Hop.Response);
        Assert.Equal([_dns.Address], _settings.Settings.RecentDnsServers);
    }

    /// <summary>Verifies that a non-HTTP(S) URL and a connect-to address with a port are input errors.</summary>
    [Fact]
    public async Task RedirectCheck_ReportsInputErrors()
    {
        var vm = new RedirectCheckViewModel(_platform, History(), () => Pki.TrustStore()) { Url = "ftp://example.test/" };
        await vm.CheckCommand.ExecuteAsync(null);
        Assert.Contains("http:// or https://", vm.ErrorMessage);

        vm.Url = "http://example.test/";
        vm.ConnectTo = "10.0.0.1:8080";
        await vm.CheckCommand.ExecuteAsync(null);
        Assert.Contains("The port comes from the URL", vm.ErrorMessage);
    }

    /// <summary>Verifies that the DNS server history is shared, canonical, newest first and limited in size.</summary>
    [Fact]
    public void History_IsSharedCanonicalAndLimited()
    {
        var history = History();
        var lookup = new DnsLookupViewModel(_platform, history);
        var email = new EmailViewModel(_platform, history, () => Pki.TrustStore());

        history.Remember("8.8.8.8:53");
        history.Remember("1.1.1.1");
        history.Remember("8.8.8.8");
        history.Remember("");
        history.Remember("not valid!");
        Assert.Equal(["8.8.8.8", "1.1.1.1"], _settings.Settings.RecentDnsServers);
        Assert.Equal(["8.8.8.8", "1.1.1.1"], email.DnsServer.Recent);
        Assert.Same(lookup.DnsServer.Recent, email.DnsServer.Recent);

        for (var i = 1; i <= 10; i++)
        {
            history.Remember($"192.0.2.{i}");
        }

        Assert.Equal(DnsServerHistory.MaxEntries, history.Servers.Count);
        Assert.Equal(DnsServerHistory.MaxEntries, _settings.Settings.RecentDnsServers.Count);
        Assert.Equal("192.0.2.10", history.Servers[0]);
    }

    /// <summary>Verifies that a remembered IPv6 server with a port survives saving and loading the settings.</summary>
    [Fact]
    public void History_SurvivesASettingsRoundTrip()
    {
        using var temp = new TempFolder();
        var path = Path.Combine(temp.Path, "CertCheck.settings.json");
        var store = new JsonSettingsStore(path);
        new DnsServerHistory(store, () => "System").Remember("[2001:db8::53]:5353");

        var reloaded = new JsonSettingsStore(path);
        Assert.Equal(["[2001:db8::53]:5353"], reloaded.Settings.RecentDnsServers);
        Assert.Equal(["[2001:db8::53]:5353"], new DnsServerHistory(reloaded, () => "System").Servers);
    }

    /// <summary>Verifies that scanning a redirect hop scans its server, with its host name, on the Scan page.</summary>
    [Fact]
    public async Task MainWindow_RedirectScanHandlerScansTheServerOnTheScanPage()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var vm = new MainWindowViewModel(_platform, _settings, () => Pki.TrustStore(), new FakeDownloader(), new FakeRevocationTransport(), dnsHistory: History());
        Assert.Equal(8, vm.NavItems.Count);
        vm.Scan.ProbeProtocols = false;
        vm.Scan.CheckRevocation = false;
        vm.SelectedNav = vm.NavItems.Single(n => n.Page == vm.Redirect);
        Assert.True(vm.IsRedirectPage);

        vm.Redirect.ScanHandler!(server.Target, "www.example.test");
        Assert.True(vm.IsScanPage);
        Assert.Equal(server.Target, vm.Scan.Target);
        Assert.Equal("www.example.test", vm.Scan.ServerNameOverride);

        // Like the other pages' "open in" actions, it scans on arrival, so no old result shows under the new target.
        Assert.NotNull(vm.Scan.ScanCommand.ExecutionTask);
        await vm.Scan.ScanCommand.ExecutionTask.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
        Assert.Null(vm.Scan.ErrorMessage);
        Assert.True(vm.Scan.HasResult);
        Assert.Equal(server.Target, vm.Scan.ResultTitle);
        Assert.Contains(vm.Scan.ConnectionRows, r => r is { Label: "Server name (SNI)", Value: "www.example.test" });
        Assert.Same(vm.Dns.DnsServer.Recent, vm.Email.DnsServer.Recent);
    }

    /// <summary>Verifies that the Email sidebar subtitle is no longer than the other entries' subtitles.</summary>
    [Fact]
    public void MainWindow_EmailNavSubtitle_IsNoWiderThanTheOthers()
    {
        // The sidebar has a fixed width and subtitles don't wrap, so this one must be no longer than the others.
        var vm = new MainWindowViewModel(_platform, _settings, () => Pki.TrustStore(), new FakeDownloader(), new FakeRevocationTransport(), dnsHistory: History());

        var email = vm.NavItems.Single(n => n.Page == vm.Email);

        Assert.Equal("Email", email.Title);
        Assert.Equal("DNS records & mail TLS", email.Subtitle);
        Assert.True(email.Subtitle.Length <= vm.NavItems.Where(n => n != email).Max(n => n.Subtitle.Length), email.Subtitle);
    }
}
