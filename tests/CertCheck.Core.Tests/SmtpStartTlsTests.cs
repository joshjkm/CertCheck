using System.Diagnostics;
using CertCheck.Core.Interop;
using CertCheck.Core.Tests.Infrastructure;
using CertCheck.Core.Tls;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests for scanning with SMTP STARTTLS: the plain-text SMTP exchange (<see cref="SmtpStartTls"/>) that
/// <see cref="TlsScanner"/> runs before the TLS handshake.
/// </summary>
public class SmtpStartTlsTests
{
    /// <summary>The shared test PKI.</summary>
    private static readonly StandardPki Pki = StandardPki.Instance;
    /// <summary>The greeting the test SMTP server sends by default.</summary>
    private const string DefaultBanner = "220 mail.test ESMTP";

    /// <summary>
    /// Scans <paramref name="server"/>, with SMTP STARTTLS and a 5-second step timeout by default, probing protocol
    /// versions only when <paramref name="probe"/> is true.
    /// </summary>
    private static Task<TlsScanResult> ScanAsync(TestTlsServer server, StartTlsProtocol startTls = StartTlsProtocol.Smtp,
        TimeSpan? timeout = null, string? sni = null, bool probe = false, CancellationToken? cancellationToken = null,
        TimeSpan? overallTimeout = null) =>
        new TlsScanner(Pki.TrustStore()).ScanAsync(new TlsScanRequest
        {
            Target = server.Target,
            StartTls = startTls,
            ProbeProtocolVersions = probe,
            ServerNameOverride = sni,
            Timeout = timeout ?? TimeSpan.FromSeconds(5),
            OverallTimeout = overallTimeout,
        }, cancellationToken ?? TestContext.Current.CancellationToken);

    /// <summary>
    /// Waits up to 5 seconds until <paramref name="done"/> accepts the commands the server received, and returns them.
    /// The scanner sends QUIT without waiting for the reply, so the server needs a moment to record it.
    /// </summary>
    private static async Task<IReadOnlyList<string>> WaitForCommandsAsync(SmtpScript smtp, Func<IReadOnlyList<string>, bool> done)
    {
        var deadline = Stopwatch.StartNew();
        while (!done(smtp.Commands) && deadline.Elapsed < TimeSpan.FromSeconds(5))
        {
            await Task.Delay(20, TestContext.Current.CancellationToken);
        }

        return smtp.Commands;
    }

    /// <summary>
    /// Verifies that a scan over SMTP STARTTLS gives the same findings as a plain TLS scan of the same chain, with the
    /// banner, after sending only EHLO and STARTTLS.
    /// </summary>
    [Fact]
    public async Task HappyPath_ReturnsCertificatesChainAndBanner()
    {
        using var plainServer = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate], smtp: new SmtpScript());

        var plain = await ScanAsync(plainServer, StartTlsProtocol.None, sni: "www.example.test");
        var result = await ScanAsync(server, sni: "www.example.test");

        Assert.Equal(plain.Analysis.Findings.Select(f => f.Code).Order(), result.Analysis.Findings.Select(f => f.Code).Order());
        Assert.Contains(result.Analysis.Findings, f => f.Code == FindingCode.HostnameMatch);
        Assert.True(result.Analysis.IsTrusted);
        Assert.Equal(2, result.ServedCertificates.Count);
        Assert.Equal(Pki.Leaf.Sha256, result.ServedCertificates[0].Sha256Fingerprint);
        Assert.StartsWith("TLSv1.", result.Protocol);
        Assert.Equal(DefaultBanner, result.SmtpBanner);
        Assert.Equal(["EHLO certcheck.invalid", "STARTTLS"], server.Smtp!.Commands);
        Assert.Equal(1, server.Smtp.GreetingsSent);
    }

    /// <summary>Verifies that a plain TLS scan, the default, runs no SMTP exchange.</summary>
    [Fact]
    public async Task PlainScanOfSameServer_Unchanged()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);

        var result = await ScanAsync(server, StartTlsProtocol.None);

        Assert.Equal(StartTlsProtocol.None, new TlsScanRequest { Target = server.Target }.StartTls);
        Assert.Null(server.Smtp);
        Assert.Null(result.SmtpBanner);
        Assert.Equal(2, result.ServedCertificates.Count);
        Assert.StartsWith("TLSv1.", result.Protocol);
    }

    /// <summary>
    /// Verifies that a server that doesn't offer STARTTLS fails the scan as not offered, and the scanner sends QUIT
    /// instead of STARTTLS.
    /// </summary>
    [Fact]
    public async Task NoStartTlsCapability_FailsWithNotOffered_AndSendsQuit()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate], smtp: new SmtpScript { Capabilities = ["PIPELINING"] });

        var ex = await Assert.ThrowsAsync<TlsScanException>(() => ScanAsync(server));

        Assert.Equal(TlsFailureKind.StartTlsNotOffered, ex.Kind);
        Assert.Equal(DefaultBanner, ex.Banner);
        var commands = await WaitForCommandsAsync(server.Smtp!, c => c.Contains("QUIT"));
        Assert.Equal("QUIT", commands[^1]);
        Assert.DoesNotContain("STARTTLS", commands);
        Assert.Equal(["EHLO certcheck.invalid", "QUIT"], commands);
    }

    /// <summary>
    /// Verifies that the STARTTLS capability is recognized in any letter case and position in the EHLO reply, but not
    /// as part of another keyword.
    /// </summary>
    [Theory]
    [InlineData(new[] { "starttls" }, true)]
    [InlineData(new[] { "AUTH PLAIN", "STARTTLS" }, true)]
    [InlineData(new[] { "STARTTLS", "8BITMIME" }, true)]
    [InlineData(new[] { "X-STARTTLS-NOT" }, false)]
    [InlineData(new[] { "STARTTLSX" }, false)]
    public async Task CapabilityMatching(string[] capabilities, bool offered)
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate], smtp: new SmtpScript { Capabilities = capabilities });

        if (offered)
        {
            var result = await ScanAsync(server);
            Assert.Equal(DefaultBanner, result.SmtpBanner);
            Assert.Equal(2, result.ServedCertificates.Count);
        }
        else
        {
            var ex = await Assert.ThrowsAsync<TlsScanException>(() => ScanAsync(server));
            Assert.Equal(TlsFailureKind.StartTlsNotOffered, ex.Kind);
            Assert.DoesNotContain("STARTTLS", server.Smtp!.Commands);
        }
    }

    /// <summary>
    /// Verifies that a greeting other than 220 fails the scan as a bad greeting, quoting it, without sending any
    /// command.
    /// </summary>
    [Fact]
    public async Task GreetingNot220_FailsWithBadGreeting()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate], smtp: new SmtpScript { Greeting = "554 no service" });

        var ex = await Assert.ThrowsAsync<TlsScanException>(() => ScanAsync(server));

        Assert.Equal(TlsFailureKind.BadGreeting, ex.Kind);
        Assert.Contains("554 no service", ex.Message);
        Assert.Equal("554 no service", ex.Banner);
        Assert.Empty(server.Smtp!.Commands);
    }

    /// <summary>
    /// Verifies that a banner from another protocol, such as SSH or IMAP, fails at once as a bad greeting instead of
    /// waiting for more lines.
    /// </summary>
    [Theory]
    [InlineData("SSH-2.0-OpenSSH_9.6")]
    [InlineData("* OK [CAPABILITY IMAP4rev1 STARTTLS] IMAP server ready")]
    public async Task NonSmtpBanner_FailsWithBadGreeting_WithoutWaitingForMore(string banner)
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate], smtp: new SmtpScript { Greeting = banner });

        var ex = await Assert.ThrowsAsync<TlsScanException>(() => ScanAsync(server, timeout: TimeSpan.FromMilliseconds(500)));

        // Read as the start of a multi-line reply, the banner would wait for more lines and time out (NoGreeting).
        Assert.Equal(TlsFailureKind.BadGreeting, ex.Kind);
        Assert.Contains(banner, ex.Message);
        Assert.Equal(banner, ex.Banner);
        Assert.Empty(server.Smtp!.Commands);
    }

    /// <summary>
    /// Verifies that a server that never greets fails the scan as no greeting once the step timeout has passed.
    /// </summary>
    [Fact]
    public async Task NoGreeting_TimesOutWithNoGreeting()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate], smtp: new SmtpScript { SilentGreeting = true });
        var started = Stopwatch.StartNew();

        var ex = await Assert.ThrowsAsync<TlsScanException>(() => ScanAsync(server, timeout: TimeSpan.FromMilliseconds(500)));

        Assert.Equal(TlsFailureKind.NoGreeting, ex.Kind);
        Assert.Null(ex.Banner);
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(3), $"Took {started.Elapsed}");
    }

    /// <summary>
    /// Verifies that a rejected EHLO fails the scan as EHLO rejected, naming the EHLO name, without sending STARTTLS.
    /// </summary>
    [Fact]
    public async Task EhloRejected_FailsWithEhloRejected_AndNeverSendsStartTls()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate], smtp: new SmtpScript { EhloReply = "550 5.7.1 HELO name rejected" });

        var ex = await Assert.ThrowsAsync<TlsScanException>(() => ScanAsync(server));

        Assert.Equal(TlsFailureKind.EhloRejected, ex.Kind);
        Assert.Contains("550 5.7.1 HELO name rejected", ex.Message);
        Assert.Contains(SmtpStartTls.EhloName, ex.Message);
        Assert.Equal(DefaultBanner, ex.Banner);
        Assert.DoesNotContain("STARTTLS", server.Smtp!.Commands);
    }

    /// <summary>
    /// Verifies that a refused STARTTLS command fails the scan as STARTTLS refused, quoting the reply code.
    /// </summary>
    [Fact]
    public async Task StartTlsRefused()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate], smtp: new SmtpScript { StartTlsReply = "454 TLS not available" });

        var ex = await Assert.ThrowsAsync<TlsScanException>(() => ScanAsync(server));

        Assert.Equal(TlsFailureKind.StartTlsRefused, ex.Kind);
        Assert.Contains("454", ex.Message);
        Assert.Equal(DefaultBanner, ex.Banner);
    }

    /// <summary>
    /// Verifies that multi-line greetings and replies are parsed when they arrive one byte at a time, the banner being
    /// the first line.
    /// </summary>
    [Fact]
    public async Task MultiLineGreetingAndReplies_ParsedAcrossSegments()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate],
            smtp: new SmtpScript { Greeting = "220-first\r\n220 second", SplitWritesIntoBytes = true });

        var result = await ScanAsync(server);

        Assert.Equal("220-first", result.SmtpBanner);
        Assert.Equal(2, result.ServedCertificates.Count);
        Assert.Equal(["EHLO certcheck.invalid", "STARTTLS"], server.Smtp!.Commands);
    }

    /// <summary>Verifies that replies with bare line feeds instead of CRLF are accepted.</summary>
    [Fact]
    public async Task BareLineFeeds_AreTolerated()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate], smtp: new SmtpScript { Greeting = "220-first\n220 second" });

        var result = await ScanAsync(server);

        Assert.Equal("220-first", result.SmtpBanner);
        Assert.Equal(2, result.ServedCertificates.Count);
    }

    /// <summary>
    /// Verifies that an endless reply to EHLO is cut off at a size limit and fails the scan promptly.
    /// </summary>
    [Fact]
    public async Task EndlessReply_IsCapped()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate], smtp: new SmtpScript { EndlessReply = true });
        var started = Stopwatch.StartNew();

        // The overall deadline makes this test fail in seconds, instead of hanging, if the reply isn't capped.
        var ex = await Assert.ThrowsAsync<TlsScanException>(() => ScanAsync(server, overallTimeout: TimeSpan.FromSeconds(10)));

        // The endless reply is the answer to EHLO, so STARTTLS was never sent.
        Assert.Equal(TlsFailureKind.EhloRejected, ex.Kind);
        Assert.Contains("too long", ex.Message);
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(5), $"Took {started.Elapsed}");
    }

    /// <summary>
    /// Verifies that a huge greeting line is cut off at a size limit and fails the scan promptly as a bad greeting.
    /// </summary>
    [Fact]
    public async Task HugeGreetingLine_IsCapped()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate],
            smtp: new SmtpScript { Greeting = "220 " + new string('x', 100_000) });
        var started = Stopwatch.StartNew();

        var ex = await Assert.ThrowsAsync<TlsScanException>(() => ScanAsync(server));

        Assert.Equal(TlsFailureKind.BadGreeting, ex.Kind);
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(5), $"Took {started.Elapsed}");
    }

    /// <summary>Verifies that cancelling during the SMTP exchange stops the scan promptly.</summary>
    [Fact]
    public async Task CancelDuringExchange_Stops()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate], smtp: new SmtpScript { SilentGreeting = true });
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        cts.CancelAfter(TimeSpan.FromMilliseconds(300));
        var started = Stopwatch.StartNew();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            ScanAsync(server, timeout: TimeSpan.FromSeconds(10), cancellationToken: cts.Token));

        Assert.True(started.Elapsed < TimeSpan.FromSeconds(3), $"Took {started.Elapsed}");
    }

    /// <summary>
    /// Verifies that the retry for a server that supports only legacy protocols repeats the SMTP exchange on its new
    /// connection.
    /// </summary>
    [Fact]
    public async Task LegacyRetry_RepeatsTheSmtpExchange()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate],
            minVersion: LibSsl.TLS1_VERSION, maxVersion: LibSsl.TLS1_1_VERSION, smtp: new SmtpScript());

        var result = await ScanAsync(server);

        Assert.Contains(result.ConnectionFindings, f => f.Code == FindingCode.LegacyOnly && f.Severity == Severity.Error);
        Assert.Equal(2, result.ServedCertificates.Count);
        Assert.Equal(DefaultBanner, result.SmtpBanner);
        Assert.Equal(2, server.Smtp!.GreetingsSent);
    }

    /// <summary>
    /// Verifies that when the legacy protocol retry is turned away at the greeting, the scan reports the first
    /// connection's handshake failure.
    /// </summary>
    [Fact]
    public async Task LegacyRetry_RefusedSecondConnection_KeepsTheFirstHandshakeError()
    {
        // The first connection gets as far as the handshake (which fails on the protocol version); the permissive retry
        // is turned away at the greeting. The scan must report the handshake, not the retry's greeting.
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate],
            minVersion: LibSsl.TLS1_VERSION, maxVersion: LibSsl.TLS1_1_VERSION, smtp: new SmtpScript { LaterGreeting = "421 too many connections" });

        var ex = await Assert.ThrowsAsync<TlsScanException>(() => ScanAsync(server));

        Assert.Equal(2, server.Smtp!.GreetingsSent);
        Assert.Equal(TlsFailureKind.HandshakeFailed, ex.Kind);
        Assert.DoesNotContain("421", ex.Message);
        Assert.Equal(DefaultBanner, ex.Banner);
    }

    /// <summary>
    /// Verifies that the overall deadline stops a server that sends its greeting a byte at a time, though no single
    /// read exceeds the step timeout.
    /// </summary>
    [Fact]
    public async Task OverallDeadline_StopsATricklingServer()
    {
        // The greeting takes far longer than the deadline to arrive, yet every single read is well inside the per-step
        // timeout.
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate],
            smtp: new SmtpScript { Greeting = "220 " + new string('x', 5_000), SplitWritesIntoBytes = true });
        var started = Stopwatch.StartNew();

        var ex = await Assert.ThrowsAsync<TlsScanException>(() =>
            ScanAsync(server, timeout: TimeSpan.FromSeconds(1), overallTimeout: TimeSpan.FromMilliseconds(1500)));

        Assert.Equal(TlsFailureKind.Other, ex.Kind);
        Assert.Contains("deadline", ex.Message);
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(4), $"Took {started.Elapsed}");
    }

    /// <summary>Verifies that a healthy scan finishes within the overall deadline.</summary>
    [Fact]
    public async Task OverallDeadline_NotHit_ByAHealthyScan()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate], smtp: new SmtpScript());

        var result = await ScanAsync(server, overallTimeout: TimeSpan.FromSeconds(30));

        Assert.Equal(DefaultBanner, result.SmtpBanner);
        Assert.Equal(2, result.ServedCertificates.Count);
    }

    /// <summary>
    /// Verifies that cancellation by the caller throws <see cref="OperationCanceledException"/> even when an overall
    /// deadline is set.
    /// </summary>
    [Fact]
    public async Task CallerCancel_StillThrowsOperationCanceled_WithDeadlineSet()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate], smtp: new SmtpScript { SilentGreeting = true });
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        cts.CancelAfter(TimeSpan.FromMilliseconds(300));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            ScanAsync(server, timeout: TimeSpan.FromSeconds(10), cancellationToken: cts.Token, overallTimeout: TimeSpan.FromSeconds(20)));
    }

    /// <summary>
    /// Verifies that protocol version probes are not run with STARTTLS, even when requested, so no protocol findings
    /// are reported.
    /// </summary>
    [Fact]
    public async Task ProtocolProbes_NotRunWithStartTls()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate], smtp: new SmtpScript());

        // ProbeProtocolVersions left on: probes would start TLS without the SMTP exchange and find no protocol at all.
        var result = await ScanAsync(server, timeout: TimeSpan.FromMilliseconds(500), probe: true);

        Assert.Equal(DefaultBanner, result.SmtpBanner);
        Assert.Empty(result.Protocols);
        Assert.DoesNotContain(result.ConnectionFindings, f => f.Code is FindingCode.NoModernProtocol or FindingCode.DeprecatedProtocol
            or FindingCode.Tls13NotSupported or FindingCode.ModernProtocolSupported);
        Assert.Equal(1, server.Smtp!.GreetingsSent);
        Assert.Equal(["EHLO certcheck.invalid", "STARTTLS"], server.Smtp.Commands);
    }
}
