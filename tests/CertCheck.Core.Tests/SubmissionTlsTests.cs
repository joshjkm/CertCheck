using System.Net;
using System.Net.Sockets;
using CertCheck.Core.Dns;
using CertCheck.Core.Email;
using CertCheck.Core.Tests.Infrastructure;
using CertCheck.Core.Tls;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests for the submission ports (587 with STARTTLS, 465 with TLS from the first byte), checked on the MX hosts
/// alongside port 25. Test servers stand in for each port on loopback addresses; the ports are random, the roles are
/// what matters.
/// </summary>
public sealed class SubmissionTlsTests : IDisposable
{
    /// <summary>The shared test PKI.</summary>
    private static readonly StandardPki Pki = StandardPki.Instance;
    /// <summary>A certificate valid for mail1.example.test and mail2.example.test.</summary>
    private static readonly Lazy<TestCert> MxCert = new(() => TestPki.Leaf(Pki.Intermediate, "mail1.example.test", ["mail1.example.test", "mail2.example.test"], rsa: false));

    /// <summary>Gets the cancellation token of the current test.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>The DNS server: example.test has the MX host mail1.example.test at 127.0.0.1.</summary>
    private readonly TestDnsServer _dns = new(new TestZone()
        .Mx("example.test", 10, "mail1.example.test")
        .A("mail1.example.test", "127.0.0.1"));

    /// <summary>The test servers started by <see cref="Start"/>.</summary>
    private readonly List<TestTlsServer> _servers = [];

    /// <summary>Stops the test TLS and DNS servers.</summary>
    public void Dispose()
    {
        _servers.ForEach(s => s.Dispose());
        _dns.Dispose();
    }

    /// <summary>
    /// Starts a test server presenting <paramref name="cert"/> on 127.0.0.<paramref name="address"/>, with an SMTP
    /// STARTTLS exchange when <paramref name="smtp"/> is set and TLS from the first byte otherwise.
    /// </summary>
    private TestTlsServer Start(TestCert cert, SmtpScript? smtp, int address = 1)
    {
        var server = new TestTlsServer(cert, [Pki.Intermediate], smtp: smtp, address: new IPAddress([127, 0, 0, (byte)address]));
        _servers.Add(server);
        return server;
    }

    /// <summary>Returns a port that nothing listens on.</summary>
    private static int ClosedPort()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return port;
    }

    /// <summary>
    /// Runs the e-mail check of example.test with port 25, submission (587) and submissions (465) on the given ports,
    /// checking the submission ports only when <paramref name="submission"/> is true.
    /// </summary>
    private async Task<EmailReport> Check(int relayPort, int submissionPort, int submissionsPort, bool submission = true)
    {
        var resolver = await DnsClientResolver.CreateAsync(new DnsResolverOptions { Server = _dns.Address, Timeout = TimeSpan.FromSeconds(2) }, Ct);
        var checker = new EmailChecker(resolver, null, new TlsScanner(Pki.TrustStore()))
        {
            MailPort = relayPort, SubmissionPort = submissionPort, SubmissionsPort = submissionsPort,
        };
        return await checker.CheckAsync(new EmailRequest
        {
            Domain = "example.test", CheckSubmissionTls = submission, MailTlsTimeout = TimeSpan.FromSeconds(2), FetchMtaStsPolicy = false,
        }, Ct);
    }

    /// <summary>Returns the result for the submission port of <paramref name="service"/>.</summary>
    private static MailTlsReport Port(EmailReport report, MailService service) => report.SubmissionTls.Single(r => r.Service == service);

    /// <summary>
    /// Verifies that when port 25 is blocked the submission ports are still checked, with STARTTLS on one and TLS from
    /// the first byte on the other.
    /// </summary>
    [Fact]
    public async Task Port25Blocked_SubmissionPortsStillCheckTheCertificates()
    {
        var starttls = Start(MxCert.Value, new SmtpScript());
        var tls = Start(MxCert.Value, null);

        var report = await Check(ClosedPort(), starttls.Port, tls.Port);

        Assert.True(report.MailTls!.PortBlocked);
        var submission = Port(report, MailService.Submission);
        var submissions = Port(report, MailService.Submissions);
        Assert.Equal(starttls.Port, submission.Port);
        Assert.Equal($"port {tls.Port} (submission, TLS)", submissions.PortText);
        Assert.Contains(submission.Hosts[0].Findings, f => f.Code == FindingCode.MailTlsOk && f.Title == $"Port {starttls.Port}: STARTTLS and certificate OK on 1 address");
        Assert.Contains(submissions.Hosts[0].Findings, f => f.Code == FindingCode.MailTlsOk && f.Title == $"Port {tls.Port}: TLS and certificate OK on 1 address");
        Assert.StartsWith("127.0.0.1 · STARTTLS yes · TLS 1.3", MailTlsChecker.DescribeAddress(submission.Hosts[0].Addresses[0], DateTimeOffset.UtcNow));
        Assert.StartsWith("127.0.0.1 · TLS 1.3", MailTlsChecker.DescribeAddress(submissions.Hosts[0].Addresses[0], DateTimeOffset.UtcNow));
        Assert.DoesNotContain(report.AllFindings, f => f.Severity == Severity.Error);
    }

    /// <summary>
    /// Verifies that port 25 and both submission ports are checked in one run, each with its own section in the text
    /// report.
    /// </summary>
    [Fact]
    public async Task AllThreePorts_AreCheckedTogether()
    {
        var relay = Start(MxCert.Value, new SmtpScript());
        var starttls = Start(MxCert.Value, new SmtpScript());
        var tls = Start(MxCert.Value, null);

        var report = await Check(relay.Port, starttls.Port, tls.Port);

        Assert.False(report.MailTls!.PortBlocked);
        Assert.Equal(2, report.SubmissionTls.Count);
        Assert.All(report.SubmissionTls, r => Assert.Contains(r.Hosts[0].Findings, f => f.Code == FindingCode.MailTlsOk));
        var text = EmailChecker.ToText(report);
        Assert.Contains("== Mail server TLS ==", text);
        Assert.Contains($"== Mail server TLS, port {starttls.Port} (submission, STARTTLS) ==", text);
        Assert.Contains($"== Mail server TLS, port {tls.Port} (submission, TLS) ==", text);
        Assert.Contains($"mail1.example.test (port {tls.Port} (submission, TLS))", text);
    }

    /// <summary>Verifies that a submission port without STARTTLS is a warning that mentions passwords.</summary>
    [Fact]
    public async Task SubmissionWithoutStartTls_Warns()
    {
        var starttls = Start(MxCert.Value, new SmtpScript { Capabilities = ["PIPELINING", "AUTH PLAIN"] });

        var report = await Check(ClosedPort(), starttls.Port, ClosedPort());

        var finding = Assert.Single(Port(report, MailService.Submission).Hosts[0].Findings, f => f.Code == FindingCode.MailTlsStartTlsNotOffered);
        Assert.Equal(Severity.Warning, finding.Severity);
        Assert.Equal($"Port {starttls.Port}: Mail server does not offer STARTTLS", finding.Title);
        Assert.Contains("password", finding.Detail);
    }

    /// <summary>
    /// Verifies that an expired certificate on a submission port is an error, not ranked by MTA-STS, with the port in
    /// the title.
    /// </summary>
    [Fact]
    public async Task ExpiredCertificate_IsAnError_NotRankedByMtaSts()
    {
        var expired = TestPki.Leaf(Pki.Intermediate, "mail1.example.test", rsa: false,
            notBefore: DateTimeOffset.UtcNow.AddDays(-100), notAfter: DateTimeOffset.UtcNow.AddDays(-2));
        var tls = Start(expired, null);

        var report = await Check(ClosedPort(), ClosedPort(), tls.Port);

        var finding = Assert.Single(Port(report, MailService.Submissions).Hosts[0].Findings, f => f.Code == FindingCode.Expired);
        Assert.Equal(Severity.Error, finding.Severity);
        Assert.StartsWith($"Port {tls.Port}: ", finding.Title);
    }

    /// <summary>
    /// Verifies that a certificate not valid for the MX host name is only a warning on a submission port, since mail
    /// clients may use another name.
    /// </summary>
    [Fact]
    public async Task NameMismatch_IsAWarning_ClientsMayUseAnotherName()
    {
        var other = TestPki.Leaf(Pki.Intermediate, "smtp.example.test", rsa: false);
        var starttls = Start(other, new SmtpScript());

        var report = await Check(ClosedPort(), starttls.Port, ClosedPort());

        var finding = Assert.Single(Port(report, MailService.Submission).Hosts[0].Findings, f => f.Code == FindingCode.HostnameMismatch);
        Assert.Equal(Severity.Warning, finding.Severity);
        Assert.Contains("check that name on Scan Website", finding.Detail);
    }

    /// <summary>
    /// Verifies that a submission port closed on every host gives a single informational finding and no warnings.
    /// </summary>
    [Fact]
    public async Task PortClosedEverywhere_IsInfoOnce()
    {
        var report = await Check(ClosedPort(), ClosedPort(), ClosedPort());

        var submission = Port(report, MailService.Submission);
        Assert.True(submission.PortBlocked);
        var finding = Assert.Single(submission.AllFindings);
        Assert.Equal(Severity.Info, finding.Severity);
        Assert.Equal(FindingCode.MailTlsPortClosed, finding.Code);
        Assert.DoesNotContain(report.SubmissionTls.SelectMany(r => r.AllFindings), f => f.Severity >= Severity.Warning);
    }

    /// <summary>
    /// Verifies that a submission port closed on one host only gives an informational finding for that host.
    /// </summary>
    [Fact]
    public async Task PortClosedOnOneHostOnly_IsInfoForThatHost()
    {
        _dns.Zone.Mx("example.test", 20, "mail2.example.test").A("mail2.example.test", "127.0.0.2");
        var starttls = Start(MxCert.Value, new SmtpScript());

        var report = await Check(ClosedPort(), starttls.Port, ClosedPort());

        var submission = Port(report, MailService.Submission);
        Assert.False(submission.PortBlocked);
        Assert.Contains(submission.Hosts[0].Findings, f => f.Code == FindingCode.MailTlsOk);
        var closed = Assert.Single(submission.Hosts[1].Findings);
        Assert.Equal((Severity.Info, FindingCode.MailTlsPortClosed), (closed.Severity, closed.Code));
        Assert.Equal($"Port {starttls.Port} isn't open on mail2.example.test", closed.Title);
    }

    /// <summary>
    /// Verifies that a server that offers STARTTLS on port 587 and then fails the TLS handshake is a warning: the service
    /// is there, but broken.
    /// </summary>
    [Fact]
    public async Task StartTlsOfferedButHandshakeFails_Warns()
    {
        // Accepts STARTTLS, then answers the TLS handshake with plain text.
        var broken = new TcpListener(IPAddress.Loopback, 0);
        broken.Start();
        ServerThread.Start("broken STARTTLS", () =>
        {
            // Ends when the listener is stopped, below.
            while (true)
            {
                using var client = broken.AcceptTcpClient();
                try
                {
                    using var stream = client.GetStream();
                    using var reader = new StreamReader(stream);
                    stream.Write("220 mail.test ESMTP\r\n"u8);
                    reader.ReadLine();
                    stream.Write("250-mail.test\r\n250 STARTTLS\r\n"u8);
                    reader.ReadLine();
                    stream.Write("220 Ready to start TLS\r\n"u8);
                    stream.ReadByte();
                    stream.Write("454 TLS not available\r\n"u8);
                }
                catch (IOException)
                {
                    // The client gave up.
                }
            }
        });

        try
        {
            var port = ((IPEndPoint)broken.LocalEndpoint).Port;
            var report = await Check(ClosedPort(), port, ClosedPort());

            var finding = Assert.Single(Port(report, MailService.Submission).Hosts[0].Findings);
            Assert.Equal((Severity.Warning, FindingCode.MailTlsHandshakeFailed), (finding.Severity, finding.Code));
            Assert.StartsWith($"Port {port}:", finding.Title);
        }
        finally
        {
            broken.Stop();
        }
    }

    /// <summary>
    /// Verifies that a port that accepts connections and closes them at once is reported, for information, as not
    /// usable.
    /// </summary>
    [Fact]
    public async Task PortThatAcceptsButDropsConnections_IsNotUsable_Info()
    {
        // A front end that accepts TCP on any port and closes the connection: nothing speaks TLS behind it.
        var dropper = new TcpListener(IPAddress.Loopback, 0);
        dropper.Start();
        ServerThread.Start("dropper", () =>
        {
            // Ends when the listener is stopped, below.
            while (true)
            {
                using var client = dropper.AcceptTcpClient();
                client.Client.LingerState = new LingerOption(true, 0);
            }
        });

        try
        {
            var report = await Check(ClosedPort(), ClosedPort(), ((IPEndPoint)dropper.LocalEndpoint).Port);

            var host = Port(report, MailService.Submissions).Hosts[0];
            var finding = Assert.Single(host.Findings);
            Assert.Equal((Severity.Info, FindingCode.MailTlsPortClosed), (finding.Severity, finding.Code));
            Assert.StartsWith($"Port {((IPEndPoint)dropper.LocalEndpoint).Port} isn't usable on mail1.example.test", finding.Title);
        }
        finally
        {
            dropper.Stop();
        }
    }

    /// <summary>Verifies that the submission ports are not scanned unless asked for.</summary>
    [Fact]
    public async Task NotAskedFor_NothingIsScanned()
    {
        var starttls = Start(MxCert.Value, new SmtpScript());

        var report = await Check(ClosedPort(), starttls.Port, ClosedPort(), submission: false);

        Assert.Empty(report.SubmissionTls);
        Assert.Empty(starttls.Smtp!.Commands);
    }
}
