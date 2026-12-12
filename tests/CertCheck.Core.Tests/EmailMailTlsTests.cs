using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using CertCheck.Core.Dns;
using CertCheck.Core.Email;
using CertCheck.Core.Tests.Infrastructure;
using CertCheck.Core.Tls;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests for the mail server TLS step of <see cref="EmailChecker"/>: every MX address is scanned with STARTTLS on one
/// port. Test SMTP servers listen on 127.0.0.1, 127.0.0.2, … with a shared port, and the MX hosts resolve to those
/// addresses.
/// </summary>
public sealed class EmailMailTlsTests : IDisposable
{
    /// <summary>The shared test PKI.</summary>
    private static readonly StandardPki Pki = StandardPki.Instance;

    /// <summary>A certificate valid for the MX host names mail1 … mail8.example.test.</summary>
    private static readonly Lazy<TestCert> MxCert = new(() => TestPki.Leaf(Pki.Intermediate, "mail1.example.test",
        Enumerable.Range(1, 8).Select(i => $"mail{i}.example.test").ToArray(), rsa: false));

    /// <summary>A certificate valid for the mail domain only, not for its MX hosts.</summary>
    private static readonly Lazy<TestCert> DomainCert = new(() => TestPki.Leaf(Pki.Intermediate, "example.test", rsa: false));

    /// <summary>A certificate for mail1.example.test that expired two days ago.</summary>
    private static readonly Lazy<TestCert> ExpiredCert = new(() => TestPki.Leaf(Pki.Intermediate, "mail1.example.test", rsa: false,
        notBefore: DateTimeOffset.UtcNow.AddDays(-100), notAfter: DateTimeOffset.UtcNow.AddDays(-2)));

    /// <summary>Gets the cancellation token of the current test.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>The DNS server the checks query; each test adds the MX hosts it needs to its zone.</summary>
    private readonly TestDnsServer _dns = new();
    /// <summary>The SMTP servers started by <see cref="Serve"/>, in the order of their addresses.</summary>
    private readonly List<TestTlsServer> _servers = [];

    /// <summary>Stops the test SMTP and DNS servers.</summary>
    public void Dispose()
    {
        _servers.ForEach(s => s.Dispose());
        _dns.Dispose();
    }

    /// <summary>Gets the zone the test DNS server answers from.</summary>
    private TestZone Zone => _dns.Zone;

    /// <summary>Returns the loopback address 127.0.0.<paramref name="n"/>.</summary>
    private static IPAddress Loopback(int n) => new([127, 0, 0, (byte)n]);

    /// <summary>
    /// Starts one SMTP server per spec on 127.0.0.1, 127.0.0.2, …, all on the same port (the checker uses one mail
    /// port), and returns that port.
    /// </summary>
    private int Serve(params (TestCert Cert, SmtpScript Smtp)[] specs)
    {
        for (var attempt = 0; ; attempt++)
        {
            var started = new List<TestTlsServer>();
            try
            {
                var port = 0;
                for (var i = 0; i < specs.Length; i++)
                {
                    var server = new TestTlsServer(specs[i].Cert, [Pki.Intermediate], smtp: specs[i].Smtp, address: Loopback(i + 1), port: port);
                    started.Add(server);
                    port = server.Port;
                }

                _servers.AddRange(started);
                return port;
            }
            catch (SocketException) when (attempt < 10)
            {
                // The port picked for 127.0.0.1 is taken on another loopback address: try another one.
                started.ForEach(s => s.Dispose());
            }
        }
    }

    /// <summary>
    /// Starts <paramref name="count"/> SMTP servers that offer STARTTLS with a valid certificate, and returns their
    /// shared port.
    /// </summary>
    private int ServeGood(int count = 1) => Serve(Enumerable.Range(0, count).Select(_ => (MxCert.Value, new SmtpScript())).ToArray());

    /// <summary>Returns a port that nothing listens on, on any loopback address.</summary>
    private static int ClosedPort()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return port;
    }

    /// <summary>Returns whether this machine can bind to the IPv6 loopback address (::1).</summary>
    private static bool HasIpv6Loopback()
    {
        if (!Socket.OSSupportsIPv6)
        {
            return false;
        }

        try
        {
            using var socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    /// <summary>
    /// Publishes an MTA-STS record and returns a fetcher that serves a policy in <paramref name="mode"/>. For
    /// <see cref="MtaStsMode.PolicyNotRead"/> the download fails with 404; for <see cref="MtaStsMode.NotConfigured"/>
    /// nothing is published and null is returned.
    /// </summary>
    private IMtaStsPolicyFetcher? MtaSts(MtaStsMode mode)
    {
        if (mode == MtaStsMode.NotConfigured)
        {
            return null;
        }

        Zone.Txt("_mta-sts.example.test", "v=STSv1; id=1");
        return mode switch
        {
            MtaStsMode.Enforce => EmailCheckerTests.PolicyServing("enforce"),
            MtaStsMode.Testing => EmailCheckerTests.PolicyServing("testing"),
            MtaStsMode.None => EmailCheckerTests.PolicyServing("none"),
            _ => new EmailCheckerTests.FakePolicyFetcher(new MtaStsPolicyDownload(
                "https://mta-sts.example.test/.well-known/mta-sts.txt", 404, null, null, null, null)),
        };
    }

    /// <summary>
    /// Runs the e-mail check of <paramref name="domain"/>, with the mail server TLS check on <paramref name="port"/>
    /// and an MTA-STS policy in <paramref name="mode"/>.
    /// </summary>
    private async Task<EmailReport> Check(int port, string domain = "example.test", MtaStsMode mode = MtaStsMode.NotConfigured,
        TimeSpan? timeout = null, bool checkMailTls = true, bool withScanner = true, CancellationToken? cancellationToken = null,
        DateTimeOffset? now = null)
    {
        var fetcher = MtaSts(mode);
        var resolver = await DnsClientResolver.CreateAsync(new DnsResolverOptions { Server = _dns.Address, Timeout = TimeSpan.FromSeconds(2) }, Ct);
        var checker = new EmailChecker(resolver, fetcher, withScanner ? new TlsScanner(Pki.TrustStore()) : null) { MailPort = port };
        return await checker.CheckAsync(new EmailRequest
        {
            Domain = domain,
            CheckMailServerTls = checkMailTls,
            MailTlsTimeout = timeout ?? TimeSpan.FromSeconds(5),
            Now = now,
        }, cancellationToken ?? Ct);
    }

    /// <summary>
    /// Returns the mail server TLS result of <paramref name="host"/>, failing the test unless there is exactly one.
    /// </summary>
    private static MailHostTls Host(EmailReport report, string host) => Assert.Single(report.MailTls!.Hosts, h => h.Server.Host == host);

    /// <summary>
    /// Verifies that every address of every MX host is scanned once with the host's name, hosts in MX preference order,
    /// and each result is attributed to its address and host.
    /// </summary>
    [Fact]
    public async Task EveryAddressOfEveryHostIsScannedAndAttributed()
    {
        // mail1 (two addresses) has a certificate for its own name; mail2 has one for the mail domain only.
        var port = Serve((MxCert.Value, new SmtpScript()), (MxCert.Value, new SmtpScript()), (DomainCert.Value, new SmtpScript()));
        Zone.Mx("example.test", 20, "mail2.example.test").Mx("example.test", 10, "mail1.example.test")
            .A("mail1.example.test", "127.0.0.1").A("mail1.example.test", "127.0.0.2").A("mail2.example.test", "127.0.0.3");

        var report = await Check(port);

        var mailTls = report.MailTls!;
        Assert.Equal(["mail1.example.test", "mail2.example.test"], mailTls.Hosts.Select(h => h.Server.Host));
        Assert.False(mailTls.PortBlocked);
        Assert.Equal(MtaStsMode.NotConfigured, mailTls.Mode);

        var mail1 = mailTls.Hosts[0];
        Assert.Equal(["127.0.0.1", "127.0.0.2"], mail1.Addresses.Select(a => a.Address));
        Assert.All(mail1.Addresses, a =>
        {
            Assert.NotNull(a.Scan);
            Assert.Equal("mail1.example.test", a.Scan.ServerName);
            Assert.Equal(MxCert.Value.Sha256, a.Scan.ServedCertificates[0].Sha256Fingerprint);
            Assert.DoesNotContain(a.Findings, f => f.Code == FindingCode.HostnameMismatch);
        });
        Assert.Equal(0, mail1.SkippedAddresses);
        Assert.Equal(FindingCode.MailTlsOk, mail1.Findings[0].Code);

        var mail2 = mailTls.Hosts[1];
        var address = Assert.Single(mail2.Addresses);
        Assert.Equal("127.0.0.3", address.Address);
        Assert.Equal("mail2.example.test", address.Scan!.ServerName);
        Assert.Contains(address.Findings, f => f.Code == FindingCode.HostnameMismatch && f.Severity == Severity.Warning);
        Assert.Contains(mail2.Findings, f => f.Code == FindingCode.HostnameMismatch);
        Assert.DoesNotContain(mail2.Findings, f => f.Code == FindingCode.MailTlsOk);

        // Each address reached its own server, exactly once, and no mail was sent.
        Assert.All(_servers, s => Assert.Equal(1, s.Smtp!.GreetingsSent));
        Assert.All(_servers, s => Assert.Equal(["EHLO certcheck.invalid", "STARTTLS"], s.Smtp!.Commands));

        // The DNS part is unchanged.
        Assert.Equal(["MX", "SPF", "DMARC", "DKIM", "MTA-STS", "TLS-RPT"], report.Sections.Select(s => s.Title));
        Assert.Contains(report.AllFindings, f => f.Code == FindingCode.HostnameMismatch);
    }

    /// <summary>
    /// Verifies that servers with STARTTLS and a valid certificate give each host one OK finding counting its
    /// addresses, and no warnings.
    /// </summary>
    [Fact]
    public async Task GoodServers_GiveOkFinding_AndNoWarnings()
    {
        var port = ServeGood(3);
        Zone.Mx("example.test", 10, "mail1.example.test").Mx("example.test", 20, "mail2.example.test")
            .A("mail1.example.test", "127.0.0.1").A("mail1.example.test", "127.0.0.2").A("mail2.example.test", "127.0.0.3");

        var mailTls = (await Check(port)).MailTls!;

        Assert.DoesNotContain(mailTls.AllFindings, f => f.Severity >= Severity.Warning);
        Assert.Empty(mailTls.GeneralFindings);
        var mail1 = mailTls.Hosts[0];
        var ok = mail1.Findings[0];
        Assert.Equal(FindingCode.MailTlsOk, ok.Code);
        Assert.Equal(Severity.Ok, ok.Severity);
        Assert.Equal("STARTTLS and certificate OK on 2 addresses", ok.Title);
        Assert.Equal("STARTTLS and certificate OK on 1 address", mailTls.Hosts[1].Findings[0].Title);
        Assert.All(mailTls.Hosts, h => Assert.True(h.Severity <= Severity.Info));
        Assert.All(mailTls.Hosts.SelectMany(h => h.Addresses), a =>
        {
            Assert.Null(a.FailureText);
            Assert.Null(a.FailureKind);
            Assert.StartsWith("TLSv1.", a.Scan!.Protocol);
            Assert.Equal("220 mail.test ESMTP", a.Scan.SmtpBanner);
        });
    }

    /// <summary>Verifies that an expired certificate is an error whatever the MTA-STS mode.</summary>
    [Theory]
    [InlineData(MtaStsMode.Enforce)]
    [InlineData(MtaStsMode.Testing)]
    [InlineData(MtaStsMode.None)]
    [InlineData(MtaStsMode.PolicyNotRead)]
    [InlineData(MtaStsMode.NotConfigured)]
    public async Task ExpiredCertificate_IsErrorInEveryMode(MtaStsMode mode)
    {
        var port = Serve((ExpiredCert.Value, new SmtpScript()));
        Zone.Mx("example.test", 10, "mail1.example.test").A("mail1.example.test", "127.0.0.1");

        var report = await Check(port, mode: mode);

        Assert.Equal(mode, report.MailTls!.Mode);
        var mail1 = Host(report, "mail1.example.test");
        Assert.Contains(mail1.Findings, f => f.Code == FindingCode.Expired && f.Severity == Severity.Error);
        Assert.Equal(Severity.Error, mail1.Severity);
        Assert.Equal(Severity.Error, mail1.Addresses[0].Severity);
        Assert.DoesNotContain(mail1.Findings, f => f.Code == FindingCode.MailTlsOk);
    }

    /// <summary>
    /// Verifies that a certificate not valid for the MX host name is an error under an enforce MTA-STS policy and a
    /// warning under testing.
    /// </summary>
    [Theory]
    [InlineData(MtaStsMode.Enforce, Severity.Error)]
    [InlineData(MtaStsMode.Testing, Severity.Warning)]
    public async Task NameMismatch_ErrorUnderEnforce_WarningUnderTesting(MtaStsMode mode, Severity expected)
    {
        var port = Serve((DomainCert.Value, new SmtpScript()));
        Zone.Mx("example.test", 10, "mail1.example.test").A("mail1.example.test", "127.0.0.1");

        var report = await Check(port, mode: mode);

        var mismatch = Assert.Single(Host(report, "mail1.example.test").Findings, f => f.Code == FindingCode.HostnameMismatch);
        Assert.Equal(expected, mismatch.Severity);
        Assert.Contains(mode == MtaStsMode.Enforce ? "enforce mode" : "(testing)", mismatch.Detail);
    }

    /// <summary>
    /// Verifies that a server that doesn't offer STARTTLS is an error under an enforce MTA-STS policy and a warning
    /// otherwise, and doesn't count as a blocked port.
    /// </summary>
    [Theory]
    [InlineData(MtaStsMode.Enforce, Severity.Error)]
    [InlineData(MtaStsMode.Testing, Severity.Warning)]
    [InlineData(MtaStsMode.None, Severity.Warning)]
    [InlineData(MtaStsMode.PolicyNotRead, Severity.Warning)]
    [InlineData(MtaStsMode.NotConfigured, Severity.Warning)]
    public async Task NoStartTls_ErrorUnderEnforce_WarningOtherwise(MtaStsMode mode, Severity expected)
    {
        var port = Serve((MxCert.Value, new SmtpScript { Capabilities = ["PIPELINING"] }));
        Zone.Mx("example.test", 10, "mail1.example.test").A("mail1.example.test", "127.0.0.1");

        var report = await Check(port, mode: mode);

        var mail1 = Host(report, "mail1.example.test");
        var address = Assert.Single(mail1.Addresses);
        Assert.Null(address.Scan);
        Assert.Equal(TlsFailureKind.StartTlsNotOffered, address.FailureKind);
        Assert.False(string.IsNullOrEmpty(address.FailureText));
        var finding = Assert.Single(mail1.Findings);
        Assert.Equal(FindingCode.MailTlsStartTlsNotOffered, finding.Code);
        Assert.Equal(expected, finding.Severity);
        Assert.False(report.MailTls!.PortBlocked);
    }

    /// <summary>
    /// Verifies that a server that greets with an error is an error under an enforce MTA-STS policy and a warning under
    /// testing, quoting the greeting.
    /// </summary>
    [Theory]
    [InlineData(MtaStsMode.Enforce, Severity.Error)]
    [InlineData(MtaStsMode.Testing, Severity.Warning)]
    public async Task ConnectedButBadGreeting_ErrorUnderEnforce(MtaStsMode mode, Severity expected)
    {
        var port = Serve((MxCert.Value, new SmtpScript { Greeting = "554 no service" }));
        Zone.Mx("example.test", 10, "mail1.example.test").A("mail1.example.test", "127.0.0.1");

        var report = await Check(port, mode: mode);

        var mail1 = Host(report, "mail1.example.test");
        Assert.Equal(TlsFailureKind.BadGreeting, mail1.Addresses[0].FailureKind);
        var finding = Assert.Single(mail1.Findings);
        Assert.Equal(FindingCode.MailTlsBadGreeting, finding.Code);
        Assert.Equal(expected, finding.Severity);
        Assert.Contains("554 no service", finding.Detail);
        Assert.False(report.MailTls!.PortBlocked);
        Assert.Empty(report.MailTls.GeneralFindings);
    }

    /// <summary>
    /// Verifies that when no address can be reached there is a single port-blocked warning, and the hosts and addresses
    /// stay listed without findings.
    /// </summary>
    [Fact]
    public async Task AllUnreachable_GivesSinglePortBlockedFinding_AndNoPerAddressFindings()
    {
        Zone.Mx("example.test", 10, "mail1.example.test").Mx("example.test", 20, "mail2.example.test")
            .A("mail1.example.test", "127.0.0.1").A("mail2.example.test", "127.0.0.2");

        var report = await Check(ClosedPort(), mode: MtaStsMode.Enforce, timeout: TimeSpan.FromMilliseconds(500));

        var mailTls = report.MailTls!;
        Assert.True(mailTls.PortBlocked);
        var blocked = Assert.Single(mailTls.AllFindings);
        Assert.Equal(FindingCode.MailTlsPortBlocked, blocked.Code);
        Assert.Equal(Severity.Warning, blocked.Severity);
        Assert.Same(blocked, Assert.Single(mailTls.GeneralFindings));
        Assert.StartsWith("Mail server TLS wasn't checked: port ", blocked.Title);
        Assert.EndsWith(" looks blocked from this network", blocked.Title);
        Assert.Contains("DNS checks above are unaffected", blocked.Detail);
        Assert.EndsWith(" Untick Check mail server TLS (port 25) to skip this check on this network.", blocked.Detail);

        // The rows stay, with their reason, but no per-address or per-host findings.
        Assert.Equal(["mail1.example.test", "mail2.example.test"], mailTls.Hosts.Select(h => h.Server.Host));
        Assert.All(mailTls.Hosts, h =>
        {
            Assert.Empty(h.Findings);
            var address = Assert.Single(h.Addresses);
            Assert.Equal(TlsFailureKind.ConnectFailed, address.FailureKind);
            Assert.False(string.IsNullOrEmpty(address.FailureText));
            Assert.Empty(address.Findings);
            Assert.Equal(Severity.Ok, address.Severity);
        });
        Assert.Contains(report.AllFindings, f => f.Code == FindingCode.MailTlsPortBlocked);
    }

    /// <summary>
    /// Verifies that an address that can't be reached while another can is a warning on that address and its host, not
    /// a blocked port.
    /// </summary>
    [Fact]
    public async Task SomeUnreachable_ReportedPerAddress()
    {
        // Only 127.0.0.1 listens on the port; 127.0.0.2 refuses.
        var port = ServeGood();
        Zone.Mx("example.test", 10, "mail1.example.test").A("mail1.example.test", "127.0.0.1").A("mail1.example.test", "127.0.0.2");

        var report = await Check(port, mode: MtaStsMode.Enforce);

        var mailTls = report.MailTls!;
        Assert.False(mailTls.PortBlocked);
        Assert.Empty(mailTls.GeneralFindings);
        var mail1 = Host(report, "mail1.example.test");
        Assert.NotNull(mail1.Addresses[0].Scan);
        var down = mail1.Addresses[1];
        Assert.Equal(TlsFailureKind.ConnectFailed, down.FailureKind);
        var finding = Assert.Single(down.Findings);
        Assert.Equal(FindingCode.MailTlsConnectFailed, finding.Code);
        Assert.Equal(Severity.Warning, finding.Severity); // Not raised by enforce mode.
        var merged = Assert.Single(mail1.Findings, f => f.Code == FindingCode.MailTlsConnectFailed);
        Assert.Contains("127.0.0.2", merged.Detail);
        Assert.DoesNotContain(mail1.Findings, f => f.Code == FindingCode.MailTlsOk);
    }

    /// <summary>
    /// Verifies that an unreachable IPv6 address of a host whose IPv4 address works is informational, and the host is
    /// still OK.
    /// </summary>
    [Fact]
    public async Task Ipv6DownWhileIpv4Works_IsInfo()
    {
        Assert.SkipUnless(HasIpv6Loopback(), "This machine has no IPv6 loopback (::1), so IPv6 reachability can't be tested.");
        var port = ServeGood(); // IPv4 only: nothing listens on [::1].
        Zone.Mx("example.test", 10, "mail1.example.test").A("mail1.example.test", "127.0.0.1").Aaaa("mail1.example.test", "::1");

        var report = await Check(port);

        var mail1 = Host(report, "mail1.example.test");
        Assert.Equal(["127.0.0.1", "::1"], mail1.Addresses.Select(a => a.Address));
        var v6 = mail1.Addresses[1];
        Assert.Equal(TlsFailureKind.ConnectFailed, v6.FailureKind);
        Assert.Equal(FindingCode.MailTlsIpv6Unreachable, Assert.Single(v6.Findings).Code);
        Assert.Contains(mail1.Findings, f => f.Code == FindingCode.MailTlsIpv6Unreachable && f.Severity == Severity.Info);
        Assert.DoesNotContain(mail1.Findings, f => f.Code == FindingCode.MailTlsConnectFailed);
        Assert.Equal(FindingCode.MailTlsOk, mail1.Findings[0].Code);
        Assert.Equal("STARTTLS and certificate OK on 1 address", mail1.Findings[0].Title);
        Assert.False(report.MailTls!.PortBlocked);
    }

    /// <summary>Verifies that a host with only an IPv6 address that can't be reached is a warning.</summary>
    [Fact]
    public async Task IPv6OnlyHostUnreachable_IsWarning()
    {
        Assert.SkipUnless(HasIpv6Loopback(), "This machine has no IPv6 loopback (::1), so IPv6 reachability can't be tested.");
        var port = ServeGood();
        Zone.Mx("example.test", 10, "mail1.example.test").Mx("example.test", 20, "mail2.example.test")
            .A("mail1.example.test", "127.0.0.1").Aaaa("mail2.example.test", "::1");

        var report = await Check(port);

        Assert.False(report.MailTls!.PortBlocked);
        Assert.Equal(FindingCode.MailTlsOk, Host(report, "mail1.example.test").Findings[0].Code);
        var mail2 = Host(report, "mail2.example.test");
        Assert.Equal(TlsFailureKind.ConnectFailed, Assert.Single(mail2.Addresses).FailureKind);
        var finding = Assert.Single(mail2.Findings);
        Assert.Equal(FindingCode.MailTlsConnectFailed, finding.Code);
        Assert.Equal(Severity.Warning, finding.Severity);
    }

    /// <summary>
    /// Verifies that only the first 16 addresses of a host are scanned, with an informational note about the rest.
    /// </summary>
    [Fact]
    public async Task MoreThan16Addresses_AreSkippedWithNote()
    {
        Zone.Mx("example.test", 10, "mail1.example.test");
        for (var i = 1; i <= 17; i++)
        {
            Zone.A("mail1.example.test", $"127.0.0.{i}");
        }

        var report = await Check(ClosedPort(), timeout: TimeSpan.FromMilliseconds(500));

        var mailTls = report.MailTls!;
        var mail1 = Assert.Single(mailTls.Hosts);
        Assert.Equal(17, mail1.Server.Addresses.Count);
        Assert.Equal(MailTlsChecker.MaxAddressesPerHost, mail1.Addresses.Count);
        Assert.Equal(16, mail1.Addresses.Select(a => a.Address).Distinct().Count());
        Assert.All(mail1.Addresses, a => Assert.Equal(TlsFailureKind.ConnectFailed, a.FailureKind));
        Assert.Equal(1, mail1.SkippedAddresses);
        var skipped = Assert.Single(mail1.Findings);
        Assert.Equal(FindingCode.MailTlsAddressesSkipped, skipped.Code);
        Assert.Equal(Severity.Info, skipped.Severity);

        // Every attempted address failed to connect, so it also counts as "port blocked"; the note stays on its host.
        Assert.True(mailTls.PortBlocked);
        Assert.Contains(mailTls.GeneralFindings, f => f.Code == FindingCode.MailTlsPortBlocked);
    }

    /// <summary>
    /// Verifies that at most six scans run at once, so seven servers that never greet take two rounds of the timeout.
    /// </summary>
    [Fact]
    public async Task AtMostSixScansRunAtOnce()
    {
        // Seven MX hosts on one silent server: each scan waits the full 1 s timeout for a greeting. With at most six at
        // once, the seventh can only start when one of the first six has ended, so the whole check takes two rounds.
        var port = Serve((MxCert.Value, new SmtpScript { SilentGreeting = true }));
        for (var i = 1; i <= 7; i++)
        {
            Zone.Mx("example.test", i * 10, $"mail{i}.example.test").A($"mail{i}.example.test", "127.0.0.1");
        }

        Assert.Equal(6, MailTlsChecker.MaxConcurrentMailScans);
        var started = Stopwatch.StartNew();
        var report = await Check(port, timeout: TimeSpan.FromSeconds(1));
        var elapsed = started.Elapsed;

        Assert.Equal(7, report.MailTls!.Hosts.Count);
        Assert.All(report.MailTls.Hosts, h => Assert.Equal(TlsFailureKind.NoGreeting, h.Addresses[0].FailureKind));
        Assert.True(elapsed >= TimeSpan.FromSeconds(1.9), $"Took {elapsed}");

        // No more than two rounds either: one scan at a time would take about 7 s.
        Assert.True(elapsed < TimeSpan.FromSeconds(3.5), $"Took {elapsed}");

        // Every address connected (and then said nothing): not "port blocked".
        Assert.False(report.MailTls.PortBlocked);
    }

    /// <summary>
    /// Verifies that the report's list of all findings names the mail server in each title that doesn't already, while
    /// the host's own findings are unchanged.
    /// </summary>
    [Fact]
    public async Task AllFindings_NameTheirMailServer()
    {
        // Two MX hosts with the same problem: the page's "All findings" list and verdict must say which is which.
        var port = Serve((MxCert.Value, new SmtpScript { Capabilities = ["PIPELINING"] }), (DomainCert.Value, new SmtpScript { Capabilities = ["PIPELINING"] }),
            (DomainCert.Value, new SmtpScript()));
        Zone.Mx("example.test", 10, "mail1.example.test").Mx("example.test", 20, "mail2.example.test").Mx("example.test", 30, "mail3.example.test")
            .A("mail1.example.test", "127.0.0.1").A("mail2.example.test", "127.0.0.2").A("mail3.example.test", "127.0.0.3");

        var report = await Check(port);

        var noStartTls = report.AllFindings.Where(f => f.Code == FindingCode.MailTlsStartTlsNotOffered).Select(f => f.Title).ToList();
        Assert.Equal(["Mail server does not offer STARTTLS (mail1.example.test)", "Mail server does not offer STARTTLS (mail2.example.test)"], noStartTls);

        // A title that already names the host is left alone.
        Assert.Contains(report.AllFindings, f => f.Code == FindingCode.HostnameMismatch && f.Title == "Not valid for mail3.example.test");

        // The host's own card and the report list them under the host, so there they stay as they are.
        Assert.Equal("Mail server does not offer STARTTLS", Assert.Single(Host(report, "mail1.example.test").Findings).Title);
    }

    /// <summary>
    /// Verifies that domains without MX, with a null MX, an IP address as MX or an MX host without addresses get no
    /// mail server TLS result and no connections.
    /// </summary>
    [Fact]
    public async Task NoMx_NullMx_MxIsAddress_NothingScanned_NoConnections()
    {
        var port = ServeGood();
        Zone.A("nomx.example.test", "127.0.0.1").Txt("nomx.example.test", "v=spf1 -all")
            .Mx("null.example.test", 0, ".")
            .Mx("ipmx.example.test", 10, "127.0.0.1")
            .Mx("noaddress.example.test", 10, "gone.example.test");

        foreach (var domain in new[] { "nomx.example.test", "null.example.test", "ipmx.example.test", "noaddress.example.test" })
        {
            var report = await Check(port, domain);
            Assert.Null(report.MailTls);
            Assert.DoesNotContain(EmailChecker.ToText(report), "== Mail server TLS ==");
        }

        Assert.Equal(0, _servers[0].Smtp!.GreetingsSent);
    }

    /// <summary>
    /// Verifies that with the mail server TLS check turned off no connection is made and only the DNS sections are
    /// reported.
    /// </summary>
    [Fact]
    public async Task CheckboxOff_NoConnections()
    {
        var port = ServeGood();
        Zone.Mx("example.test", 10, "mail1.example.test").A("mail1.example.test", "127.0.0.1");

        var report = await Check(port, checkMailTls: false);

        Assert.Null(report.MailTls);
        Assert.Equal(0, _servers[0].Smtp!.GreetingsSent);
        Assert.Equal(6, report.Sections.Count);
    }

    /// <summary>
    /// Verifies that without a TLS scanner nothing is scanned, and that a request checks mail server TLS with a
    /// 10-second timeout by default.
    /// </summary>
    [Fact]
    public async Task NoScannerGiven_NothingScanned()
    {
        var port = ServeGood();
        Zone.Mx("example.test", 10, "mail1.example.test").A("mail1.example.test", "127.0.0.1");

        var report = await Check(port, withScanner: false);

        Assert.Null(report.MailTls);
        Assert.Equal(0, _servers[0].Smtp!.GreetingsSent);
        Assert.True(new EmailRequest { Domain = "example.test" }.CheckMailServerTls);
        Assert.Equal(TimeSpan.FromSeconds(10), new EmailRequest { Domain = "example.test" }.MailTlsTimeout);
    }

    /// <summary>
    /// Verifies that a server that never greets times out with a warning without holding up the other servers.
    /// </summary>
    [Fact]
    public async Task OneSlowServer_DoesNotBlockTheOthers()
    {
        var port = Serve((MxCert.Value, new SmtpScript { SilentGreeting = true }), (MxCert.Value, new SmtpScript()));
        Zone.Mx("example.test", 10, "mail1.example.test").Mx("example.test", 20, "mail2.example.test")
            .A("mail1.example.test", "127.0.0.1").A("mail2.example.test", "127.0.0.2");
        var started = Stopwatch.StartNew();

        var report = await Check(port, timeout: TimeSpan.FromSeconds(1));

        Assert.True(started.Elapsed < TimeSpan.FromSeconds(5), $"Took {started.Elapsed}");
        var slow = Host(report, "mail1.example.test");
        Assert.Equal(TlsFailureKind.NoGreeting, slow.Addresses[0].FailureKind);
        Assert.Contains(slow.Findings, f => f.Code == FindingCode.MailTlsNoGreeting && f.Severity == Severity.Warning);
        var good = Host(report, "mail2.example.test");
        Assert.Equal(Severity.Ok, good.Severity);
        Assert.Equal(FindingCode.MailTlsOk, Assert.Single(good.Findings).Code);
        Assert.False(report.MailTls!.PortBlocked);
    }

    /// <summary>Verifies that cancelling the check stops it promptly, without waiting for the scan timeout.</summary>
    [Fact]
    public async Task Cancel_StopsPromptly()
    {
        var port = Serve((MxCert.Value, new SmtpScript { SilentGreeting = true }));
        Zone.Mx("example.test", 10, "mail1.example.test").A("mail1.example.test", "127.0.0.1");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        cts.CancelAfter(TimeSpan.FromMilliseconds(300));
        var started = Stopwatch.StartNew();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Check(port, timeout: TimeSpan.FromSeconds(10), cancellationToken: cts.Token));

        Assert.True(started.Elapsed < TimeSpan.FromSeconds(3), $"Took {started.Elapsed}");
    }

    /// <summary>
    /// Verifies that the text report has a mail server TLS section listing each host with its MTA-STS mode, address
    /// lines as on the page and its findings, in MX order.
    /// </summary>
    [Fact]
    public async Task ToText_IncludesTheMailTlsSection()
    {
        var port = Serve((MxCert.Value, new SmtpScript()), (MxCert.Value, new SmtpScript { Greeting = "554 no service" }));
        Zone.Mx("example.test", 10, "mail1.example.test").Mx("example.test", 20, "mail2.example.test")
            .A("mail1.example.test", "127.0.0.1").A("mail2.example.test", "127.0.0.2");

        var report = await Check(port, mode: MtaStsMode.Testing);
        var text = EmailChecker.ToText(report);

        var section = text[text.IndexOf("== Mail server TLS ==", StringComparison.Ordinal)..];
        var lines = section.Split(Environment.NewLine);
        Assert.Contains(lines, l => l == "mail1.example.test (MTA-STS: testing)");

        // The same line as on the page, with the server's greeting after the address.
        var row = Assert.Single(lines, l => l.StartsWith("  127.0.0.1 · ", StringComparison.Ordinal));
        Assert.Matches(@"^  127\.0\.0\.1 · banner ""220 mail\.test ESMTP"" · STARTTLS yes · TLS 1\.\d · expires \d{4}-\d{2}-\d{2} \(\d+ d\) · name ✔ · chain ✔$", row);
        Assert.Equal("  " + MailTlsChecker.DescribeAddress(Host(report, "mail1.example.test").Addresses[0], DateTimeOffset.UtcNow, withBanner: true), row);
        Assert.Contains(lines, l => l.StartsWith("  [Ok] STARTTLS and certificate OK on 1 address", StringComparison.Ordinal));
        Assert.Contains(lines, l => l.StartsWith("mail2.example.test", StringComparison.Ordinal));

        // The failure already quotes the greeting, so it isn't repeated as the banner.
        var failed = Assert.Single(lines, l => l.StartsWith("  127.0.0.2 · ", StringComparison.Ordinal));
        Assert.Contains("554 no service", failed);
        Assert.DoesNotContain("banner", failed);
        Assert.Contains(lines, l => l == "  [Warning] Mail server sent an unexpected greeting");
        Assert.True(section.IndexOf("mail1.example.test", StringComparison.Ordinal) < section.IndexOf("mail2.example.test", StringComparison.Ordinal));
    }

    /// <summary>
    /// Verifies that when the port is blocked the text report's mail server TLS section has only the note, without
    /// hosts or addresses.
    /// </summary>
    [Fact]
    public async Task ToText_PortBlocked_GivesTheNoteOnly()
    {
        Zone.Mx("example.test", 10, "mail1.example.test").Mx("example.test", 20, "mail2.example.test")
            .A("mail1.example.test", "127.0.0.1").A("mail2.example.test", "127.0.0.2");

        var text = EmailChecker.ToText(await Check(ClosedPort(), timeout: TimeSpan.FromMilliseconds(500)));

        var section = text[text.IndexOf("== Mail server TLS ==", StringComparison.Ordinal)..];
        var lines = section.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(3, lines.Length);
        Assert.StartsWith("[Warning] Mail server TLS wasn't checked: port ", lines[1]);
        Assert.Contains("DNS checks above are unaffected", lines[2]);
        Assert.DoesNotContain("127.0.0.", section);
        Assert.DoesNotContain("mail1.example.test", section);
    }

    /// <summary>
    /// Verifies that the text report marks a name mismatch and counts the days since expiry from the request time.
    /// </summary>
    [Fact]
    public async Task ToText_ShowsMismatch_AndCountsDaysFromTheRequestTime()
    {
        var port = Serve((DomainCert.Value, new SmtpScript()), (ExpiredCert.Value, new SmtpScript()));
        Zone.Mx("example.test", 10, "mail1.example.test").Mx("example.test", 20, "mail2.example.test")
            .A("mail1.example.test", "127.0.0.1").A("mail2.example.test", "127.0.0.2");
        var notAfter = new DateTimeOffset(ExpiredCert.Value.Certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);
        var now = notAfter.AddDays(5);

        var report = await Check(port, now: now);
        var text = EmailChecker.ToText(report);

        Assert.Equal(now, report.Now);
        Assert.Contains("· name ✘ · chain ✔", text);
        var expired = Assert.Single(text.Split(Environment.NewLine), l => l.StartsWith("  127.0.0.2 · ", StringComparison.Ordinal));
        Assert.Contains($" · expired {notAfter.UtcDateTime:yyyy-MM-dd} (5 d ago) · ", expired);
    }
}
