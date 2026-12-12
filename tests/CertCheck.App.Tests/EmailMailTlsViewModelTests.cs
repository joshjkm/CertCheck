using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using CertCheck.App.Services;
using CertCheck.App.ViewModels;
using CertCheck.Core.Dns;
using CertCheck.Core.Email;
using CertCheck.Core.Tests.Infrastructure;
using CertCheck.Core.Tls;

namespace CertCheck.App.Tests;

/// <summary>
/// Tests for the mail server TLS part of <see cref="EmailViewModel"/>. The test SMTP servers listen on 127.0.0.1,
/// 127.0.0.2 and so on, sharing one port.
/// </summary>
public sealed class EmailMailTlsViewModelTests : IDisposable
{
    private static readonly StandardPki Pki = StandardPki.Instance;

    /// <summary>A certificate valid for mail1.example.test to mail4.example.test.</summary>
    private static readonly Lazy<TestCert> MxCert = new(() => TestPki.Leaf(Pki.Intermediate, "mail1.example.test",
        Enumerable.Range(1, 4).Select(i => $"mail{i}.example.test").ToArray(), rsa: false));

    /// <summary>A certificate for mail1.example.test that expired two days ago.</summary>
    private static readonly Lazy<TestCert> ExpiredCert = new(() => TestPki.Leaf(Pki.Intermediate, "mail1.example.test", rsa: false,
        notBefore: DateTimeOffset.UtcNow.AddDays(-100), notAfter: DateTimeOffset.UtcNow.AddDays(-2)));

    private readonly FakePlatformServices _platform = new();
    private readonly InMemorySettingsStore _settings = new();
    private readonly TestDnsServer _dns = new();
    /// <summary>The SMTP servers the test started, stopped on disposal.</summary>
    private readonly List<TestTlsServer> _servers = [];

    /// <summary>Stops the test SMTP servers and the test DNS server.</summary>
    public void Dispose()
    {
        _servers.ForEach(s => s.Dispose());
        _dns.Dispose();
    }

    /// <summary>Gets the zone the test DNS server answers from.</summary>
    private TestZone Zone => _dns.Zone;

    /// <summary>
    /// Creates the view model for example.test, using the test DNS server and checking mail servers on
    /// <paramref name="port"/> with a short timeout; the submission ports aren't checked.
    /// </summary>
    private EmailViewModel NewViewModel(int port, bool checkMailTls = true) =>
        new(_platform, new DnsServerHistory(_settings, () => "System resolver (192.0.2.53)"), () => Pki.TrustStore())
        {
            Domain = "example.test",
            MailPort = port,
            MailTlsTimeout = TimeSpan.FromSeconds(3),
            CheckMailServerTls = checkMailTls,
            CheckSubmissionPorts = false,
            DnsServer = { Text = _dns.Address },
        };

    /// <summary>
    /// Starts one SMTP server per spec on 127.0.0.1, 127.0.0.2 and so on, all on the port the first one picks. When
    /// another program has that port on a later address, all are stopped and started again, up to ten more times.
    /// </summary>
    /// <returns>The port the servers share.</returns>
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
                    var server = new TestTlsServer(specs[i].Cert, [Pki.Intermediate], smtp: specs[i].Smtp,
                        address: new IPAddress([127, 0, 0, (byte)(i + 1)]), port: port);
                    started.Add(server);
                    port = server.Port;
                }

                _servers.AddRange(started);
                return port;
            }
            catch (SocketException) when (attempt < 10)
            {
                started.ForEach(s => s.Dispose());
            }
        }
    }

    /// <summary>Returns a loopback port that a listener has just given up, so connecting to it is refused.</summary>
    private static int ClosedPort()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return port;
    }

    /// <summary>
    /// Adds DNS records for example.test that give only informational findings: one MX on 127.0.0.1, SPF and DMARC.
    /// </summary>
    private void CleanDns()
    {
        Zone.Mx("example.test", 10, "mail1.example.test").A("mail1.example.test", "127.0.0.1")
            .Txt("example.test", "v=spf1 mx -all")
            .Txt("_dmarc.example.test", "v=DMARC1; p=reject; rua=mailto:dmarc@example.test");
    }

    /// <summary>Verifies that the check shows a card per MX host, with a row per address and its findings.</summary>
    [Fact]
    public async Task Check_FillsMailHostsWithRowsAndFindings()
    {
        var port = Serve((MxCert.Value, new SmtpScript()), (MxCert.Value, new SmtpScript { Greeting = "554 no service" }));
        Zone.Mx("example.test", 10, "mail1.example.test").Mx("example.test", 20, "mail2.example.test")
            .A("mail1.example.test", "127.0.0.1").A("mail2.example.test", "127.0.0.2");
        var vm = NewViewModel(port);
        Assert.True(vm.CheckMailServerTls);
        Assert.Equal(25, new EmailViewModel(_platform, new DnsServerHistory(_settings), () => Pki.TrustStore()).MailPort);
        Assert.True(new EmailViewModel(_platform, new DnsServerHistory(_settings), () => Pki.TrustStore()).CheckSubmissionPorts);

        await vm.CheckCommand.ExecuteAsync(null);

        Assert.Null(vm.ErrorMessage);
        Assert.True(vm.HasMailTls);
        Assert.Null(vm.MailTlsNote);
        Assert.Equal(["mail1.example.test", "mail2.example.test"], vm.MailHosts.Select(h => h.Host));

        var good = vm.MailHosts[0];
        Assert.Equal("No MTA-STS record", good.ModeText);
        Assert.True(good.IsOk);
        var row = Assert.IsType<MailAddressRowViewModel>(Assert.Single(good.Rows));
        Assert.Equal("127.0.0.1", row.Address);
        Assert.True(row.IsOk);
        Assert.Matches(@"^127\.0\.0\.1 · STARTTLS yes · TLS 1\.\d · expires \d{4}-\d{2}-\d{2} \(\d+ d\) · name ✔ · chain ✔$", row.Text);
        Assert.Equal(MailTlsChecker.DescribeAddress(row.Result, DateTimeOffset.UtcNow), row.Text);
        Assert.Equal("SMTP greeting: 220 mail.test ESMTP", row.BannerTip);
        Assert.True(good.HasFindings);
        Assert.Contains(good.Findings, f => f.Finding.Code == FindingCode.MailTlsOk);

        var bad = vm.MailHosts[1];
        Assert.True(bad.IsWarning);
        var failed = Assert.Single(bad.Rows);
        Assert.True(failed.IsWarning);
        Assert.StartsWith("127.0.0.2 · ", failed.Text);
        Assert.Contains("554 no service", failed.Text);
        Assert.Equal("SMTP greeting: 554 no service", failed.BannerTip);
        Assert.Contains(bad.Findings, f => f.Finding.Title == "Mail server sent an unexpected greeting");

        // The host's findings also join the page's full list, where their titles name the mail server.
        Assert.Contains(vm.Findings, f => f.Finding.Code == FindingCode.MailTlsBadGreeting
                                         && f.Finding.Title == "Mail server sent an unexpected greeting (mail2.example.test)");
    }

    /// <summary>Verifies that the row of a server that sent no greeting has no tooltip.</summary>
    [Fact]
    public void Row_WithoutBanner_HasNoTooltip()
    {
        var row = new MailAddressRowViewModel(new MailAddressResult("192.0.2.1", null, "The server did not send an SMTP greeting within 10 s.",
            TlsFailureKind.NoGreeting, []), DateTimeOffset.UtcNow);

        Assert.Null(row.BannerTip);
        Assert.Equal("192.0.2.1 · The server did not send an SMTP greeting within 10 s.", row.Text);
    }

    /// <summary>Verifies that if port 25 looks blocked, one note replaces the host cards and isn't an error.</summary>
    [Fact]
    public async Task Check_PortBlocked_ShowsNoteAndNoRows()
    {
        CleanDns();
        var vm = NewViewModel(ClosedPort());
        vm.MailTlsTimeout = TimeSpan.FromMilliseconds(500);

        await vm.CheckCommand.ExecuteAsync(null);

        Assert.True(vm.HasResult, vm.ErrorMessage);
        Assert.True(vm.HasMailTls);
        Assert.Empty(vm.MailHosts);
        Assert.NotNull(vm.MailTlsNote);
        Assert.Contains("looks blocked from this network", vm.MailTlsNote);
        Assert.Contains("DNS checks above are unaffected", vm.MailTlsNote);
        Assert.EndsWith("Untick Check mail server TLS (port 25) to skip this check on this network.", vm.MailTlsNote);
        Assert.Contains(vm.Findings, f => f.Finding.Code == FindingCode.MailTlsPortBlocked);
        Assert.NotEqual(Severity.Error, vm.Verdict!.Severity);

        // The copied report gives the note once, with no "timed out" line per address.
        await vm.CopyReportCommand.ExecuteAsync(null);
        var clipboard = Assert.IsType<string>(_platform.Clipboard);
        var section = clipboard[clipboard.IndexOf("== Mail server TLS ==", StringComparison.Ordinal)..];
        Assert.Contains("[Warning] Mail server TLS wasn't checked: port", section);
        Assert.DoesNotContain("127.0.0.1", section);
    }

    /// <summary>Verifies that with mail server TLS off, no mail server is contacted and nothing shows it.</summary>
    [Fact]
    public async Task CheckboxOff_NoMailSectionAndNoConnections()
    {
        var port = Serve((MxCert.Value, new SmtpScript()));
        CleanDns();
        var vm = NewViewModel(port, checkMailTls: false);

        await vm.CheckCommand.ExecuteAsync(null);

        Assert.True(vm.HasResult);
        Assert.False(vm.HasMailTls);
        Assert.Empty(vm.MailHosts);
        Assert.Null(vm.MailTlsNote);
        Assert.Equal(0, _servers[0].Smtp!.GreetingsSent);
        Assert.DoesNotContain("mail server TLS", vm.Verdict!.Summary, StringComparison.OrdinalIgnoreCase);

        await vm.CopyReportCommand.ExecuteAsync(null);
        Assert.DoesNotContain("== Mail server TLS ==", _platform.Clipboard);
    }

    /// <summary>Verifies that the copied report has the mail server TLS rows, with each server's greeting.</summary>
    [Fact]
    public async Task Copy_ReportIncludesMailSection()
    {
        var port = Serve((MxCert.Value, new SmtpScript()));
        CleanDns();
        var vm = NewViewModel(port);

        await vm.CheckCommand.ExecuteAsync(null);
        await vm.CopyReportCommand.ExecuteAsync(null);

        Assert.Contains("== Mail server TLS ==", _platform.Clipboard);
        Assert.Contains("mail1.example.test (No MTA-STS record)", _platform.Clipboard);

        // The report's line is the page's row with the server's greeting after the address.
        var row = vm.MailHosts[0].Rows[0];
        Assert.StartsWith("127.0.0.1 · STARTTLS yes", row.Text);
        Assert.Contains("  " + row.Text.Replace("127.0.0.1 · ", "127.0.0.1 · banner \"220 mail.test ESMTP\" · ", StringComparison.Ordinal),
            _platform.Clipboard);
    }

    /// <summary>Verifies that the verdict covers mail server TLS, with an expired certificate an error.</summary>
    [Fact]
    public async Task Verdict_CoversMailTlsFindings()
    {
        CleanDns();
        var good = NewViewModel(Serve((MxCert.Value, new SmtpScript())));
        await good.CheckCommand.ExecuteAsync(null);
        Assert.NotEqual(Severity.Error, good.Verdict!.Severity);
        Assert.Contains("mail server TLS", good.Verdict.Summary, StringComparison.OrdinalIgnoreCase);

        var expired = NewViewModel(Serve((ExpiredCert.Value, new SmtpScript())));
        await expired.CheckCommand.ExecuteAsync(null);

        Assert.Equal(Severity.Error, expired.Verdict!.Severity);
        Assert.True(expired.MailHosts[0].IsError);
        Assert.True(expired.MailHosts[0].Rows[0].IsError);
        Assert.Contains(expired.Findings, f => f.Finding.Code == FindingCode.Expired && f.IsError);
    }

    /// <summary>Verifies that cancelling while a mail server is silent stops the whole check quickly.</summary>
    [Fact]
    public async Task Cancel_StopsTheWholeCheck()
    {
        var port = Serve((MxCert.Value, new SmtpScript { SilentGreeting = true }));
        CleanDns();
        var vm = NewViewModel(port);
        vm.MailTlsTimeout = TimeSpan.FromSeconds(10);
        var started = Stopwatch.StartNew();

        var check = vm.CheckCommand.ExecuteAsync(null);
        // Usually long enough for the DNS part to finish, so the check is waiting for the silent mail server. On a busy
        // machine it may still be looking up records; cancelling then must say "cancelled" too.
        await Task.Delay(800, TestContext.Current.CancellationToken);

        Assert.False(check.IsCompleted);
        Assert.True(vm.CheckCommand.IsRunning);
        Assert.Contains($"mail server TLS on port {port} (", vm.Status);
        vm.CheckCancelCommand.Execute(null);
        await check;

        Assert.True(started.Elapsed < TimeSpan.FromSeconds(5), $"Took {started.Elapsed}");
        Assert.Equal("Check cancelled.", vm.Status);
        Assert.False(vm.HasResult);
        Assert.Empty(vm.MailHosts);
        Assert.Null(vm.ErrorMessage);
    }

    /// <summary>Verifies that cancelling while the DNS server is silent says cancelled, not failed.</summary>
    [Fact]
    public async Task Cancel_WhileTheDnsServerHasNotAnswered_SaysCancelled_NotFailed()
    {
        _dns.Silent = true;
        var vm = NewViewModel(25);
        vm.Timeout = TimeSpan.FromSeconds(10);

        var check = vm.CheckCommand.ExecuteAsync(null);
        await Task.Delay(300, TestContext.Current.CancellationToken);
        Assert.False(check.IsCompleted);
        vm.CheckCancelCommand.Execute(null);
        await check;

        Assert.Equal("Check cancelled.", vm.Status);
        Assert.Null(vm.ErrorMessage);
        Assert.False(vm.HasResult);
    }

    /// <summary>Verifies that the host card describes each MTA-STS mode.</summary>
    [Theory]
    [InlineData(MtaStsMode.Enforce, "MTA-STS: enforce")]
    [InlineData(MtaStsMode.Testing, "MTA-STS: testing")]
    [InlineData(MtaStsMode.None, "MTA-STS: none")]
    [InlineData(MtaStsMode.PolicyNotRead, "MTA-STS: policy not read (treated as not enforce)")]
    [InlineData(MtaStsMode.NotConfigured, "No MTA-STS record")]
    public void ModeText_ForEachMode(MtaStsMode mode, string expected)
    {
        var host = new MailHostViewModel(new MailHostTls(new MailServer(10, "mail1.example.test", ["192.0.2.1"], null), [], [], 0), mode);

        Assert.Equal(expected, host.ModeText);
    }

    /// <summary>Verifies that addresses skipped on a host show once, as the host's informational finding.</summary>
    [Fact]
    public void SkippedAddresses_ShownOnce_AsTheHostsInfoFinding()
    {
        var skipped = new Finding(Severity.Info, FindingCode.MailTlsAddressesSkipped, "2 addresses of mail1.example.test not checked", "Only the first 16.");
        var host = new MailHostViewModel(new MailHostTls(new MailServer(10, "mail1.example.test", ["192.0.2.1"], null), [], [skipped], 2), MtaStsMode.NotConfigured);

        Assert.True(host.HasFindings);
        Assert.Same(skipped, Assert.Single(host.Findings).Finding);
        Assert.Null(typeof(MailHostViewModel).GetProperty("SkippedNote"));
    }

    /// <summary>
    /// Starts a server on 127.0.0.1 with a port of its own: STARTTLS after an SMTP greeting when
    /// <paramref name="smtp"/> is set, TLS from the start otherwise.
    /// </summary>
    private TestTlsServer Start(TestCert cert, SmtpScript? smtp)
    {
        var server = new TestTlsServer(cert, [Pki.Intermediate], smtp: smtp, address: IPAddress.Loopback);
        _servers.Add(server);
        return server;
    }

    /// <summary>Verifies that when port 25 looks blocked, the submission ports' rows fill the host card.</summary>
    [Fact]
    public async Task SubmissionPorts_FillTheHostCard_WhenPort25IsBlocked()
    {
        Zone.Mx("example.test", 10, "mail1.example.test").A("mail1.example.test", "127.0.0.1");
        var starttls = Start(MxCert.Value, new SmtpScript());
        var tls = Start(MxCert.Value, null);
        var vm = NewViewModel(ClosedPort());
        vm.CheckSubmissionPorts = true;
        vm.SubmissionPort = starttls.Port;
        vm.SubmissionsPort = tls.Port;

        await vm.CheckCommand.ExecuteAsync(null);

        Assert.NotNull(vm.MailTlsNote); // Port 25 looks blocked.
        Assert.False(vm.HasPortNotes);
        var host = Assert.Single(vm.MailHosts);
        Assert.Equal("Submission ports", host.ModeText);
        var rows = host.Rows.Cast<MailAddressRowViewModel>().Select(r => r.Text).ToList();
        Assert.Equal(2, rows.Count);
        Assert.StartsWith($"{starttls.Port} · 127.0.0.1 · STARTTLS yes · TLS 1.3", rows[0]);
        Assert.StartsWith($"{tls.Port} · 127.0.0.1 · TLS 1.3", rows[1]);
        Assert.Contains(host.Findings, f => f.Title == $"Port {starttls.Port}: STARTTLS and certificate OK on 1 address");
        Assert.Contains(host.Findings, f => f.Title == $"Port {tls.Port}: TLS and certificate OK on 1 address");
    }

    /// <summary>Verifies that a submission port open on no mail server is a note, and the other ports show.</summary>
    [Fact]
    public async Task SubmissionPortNotOpenAnywhere_IsANote_AndTheOtherPortsShow()
    {
        Zone.Mx("example.test", 10, "mail1.example.test").A("mail1.example.test", "127.0.0.1");
        var relay = Start(MxCert.Value, new SmtpScript());
        var starttls = Start(MxCert.Value, new SmtpScript());
        var vm = NewViewModel(relay.Port);
        vm.CheckSubmissionPorts = true;
        vm.SubmissionPort = starttls.Port;
        vm.SubmissionsPort = ClosedPort();

        await vm.CheckCommand.ExecuteAsync(null);

        Assert.Null(vm.MailTlsNote);
        var note = Assert.Single(vm.PortNotes);
        Assert.True(note.IsInfo);
        Assert.Equal($"Port {vm.SubmissionsPort} isn't open on any mail server", note.Title);
        var host = Assert.Single(vm.MailHosts);
        Assert.Equal("No MTA-STS record", host.ModeText);
        var rows = host.Rows.Cast<MailAddressRowViewModel>().Select(r => r.Text).ToList();
        Assert.Equal([$"{relay.Port} · 127.0.0.1", $"{starttls.Port} · 127.0.0.1"], rows.Select(r => r[..r.IndexOf(" · STARTTLS", StringComparison.Ordinal)]));
        Assert.DoesNotContain(vm.Findings, f => f.Severity >= Core.Analysis.Severity.Warning && f.Finding.Code.ToString().StartsWith("MailTls", StringComparison.Ordinal));
    }

    /// <summary>Verifies that a submission port closed on one host is a "not open" row on its card.</summary>
    [Fact]
    public async Task SubmissionPortClosedOnOneHost_IsARowForThatHost()
    {
        Zone.Mx("example.test", 10, "mail1.example.test").A("mail1.example.test", "127.0.0.1")
            .Mx("example.test", 20, "mail2.example.test").A("mail2.example.test", "127.0.0.2");
        // The submission server listens on 127.0.0.1 only, so mail2.example.test (127.0.0.2) has the port closed.
        var starttls = Start(MxCert.Value, new SmtpScript());
        var vm = NewViewModel(ClosedPort());
        vm.CheckSubmissionPorts = true;
        vm.SubmissionPort = starttls.Port;
        vm.SubmissionsPort = ClosedPort();

        await vm.CheckCommand.ExecuteAsync(null);

        Assert.Equal(2, vm.MailHosts.Count);
        var closed = Assert.IsType<MailPortClosedRowViewModel>(Assert.Single(vm.MailHosts[1].Rows));
        Assert.Equal($"{starttls.Port} · not open (no address accepted a connection)", closed.Text);
        Assert.True(vm.MailHosts[1].IsInfo);
    }
}
