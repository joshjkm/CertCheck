using System.Globalization;
using CertCheck.App.ViewModels;
using CertCheck.Core.Analysis;
using CertCheck.Core.Tests.Infrastructure;
using CertCheck.Core.Tls;

namespace CertCheck.App.Tests;

/// <summary>Tests for <see cref="ScanListRowViewModel"/>, one host's row on the Scan list page.</summary>
public sealed class ScanListRowViewModelTests
{
    private static readonly StandardPki Pki = StandardPki.Instance;

    /// <summary>Scans the server without probing protocol versions.</summary>
    /// <returns>The scan result.</returns>
    private static Task<TlsScanResult> Scan(TestTlsServer s) =>
        new TlsScanner(Pki.TrustStore()).ScanAsync(new TlsScanRequest { Target = s.Target, ProbeProtocolVersions = false, Timeout = TimeSpan.FromSeconds(5) });

    /// <summary>
    /// Creates a server certificate for x.example.test and 127.0.0.1, valid from <paramref name="from"/> to
    /// <paramref name="to"/>.
    /// </summary>
    private static TestCert Leaf(DateTimeOffset from, DateTimeOffset to) =>
        TestPki.Leaf(Pki.Intermediate, "x.example.test", ipAddresses: ["127.0.0.1"], notBefore: from, notAfter: to);

    /// <summary>Verifies that a good scan shows OK for the result and chain, and the expiry with days left.</summary>
    [Fact]
    public async Task Done_ValidCertificate_ShowsOkAndExpiry()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var result = await Scan(server);
        var row = new ScanListRowViewModel(server.Target);
        row.MarkDone(result, DateTimeOffset.UtcNow);
        Assert.Equal(ScanListRowState.Done, row.State);
        Assert.Equal(Severity.Ok, row.Severity);
        Assert.Equal("OK", row.ResultText);
        Assert.Equal("OK", row.ChainText);
        Assert.False(row.HasChainProblem);
        Assert.StartsWith(result.ServedCertificates[0].NotAfter.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + " (", row.ExpiresText);
        Assert.EndsWith($"({row.DaysRemaining} d)", row.ExpiresText);
    }

    /// <summary>Verifies that expired and expiring certificates are flagged, and the expired one sorts first.</summary>
    [Fact]
    public async Task Done_ExpiredAndExpiringCertificates_AreFlagged()
    {
        var now = DateTimeOffset.UtcNow;
        using var expired = new TestTlsServer(Leaf(now.AddDays(-40), now.AddDays(-3)), [Pki.Intermediate]);
        using var soon = new TestTlsServer(Leaf(now.AddDays(-40), now.AddDays(12)), [Pki.Intermediate]);
        var a = new ScanListRowViewModel("a"); a.MarkDone(await Scan(expired), now);
        var b = new ScanListRowViewModel("b"); b.MarkDone(await Scan(soon), now);
        Assert.True(a.IsExpired); Assert.False(a.IsExpiringSoon); Assert.Equal(Severity.Error, a.Severity);
        Assert.InRange(a.DaysRemaining!.Value, -4, -3);
        Assert.True(b.IsExpiringSoon); Assert.False(b.IsExpired); Assert.Equal(Severity.Warning, b.Severity);
        Assert.InRange(b.DaysRemaining!.Value, 11, 12);
        Assert.True(a.SortKey.CompareTo(b.SortKey) < 0);
    }

    /// <summary>Verifies that a missing intermediate is a chain problem that makes the row an error.</summary>
    [Fact]
    public async Task Done_MissingIntermediate_ShowsTheChainProblem()
    {
        using var server = new TestTlsServer(Pki.Leaf, []);
        var row = new ScanListRowViewModel(server.Target);
        row.MarkDone(await Scan(server), DateTimeOffset.UtcNow);
        Assert.True(row.HasChainProblem);
        Assert.Contains("intermediate", row.ChainText, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(Severity.Error, row.Severity);
        Assert.Contains("intermediate", row.ResultText, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Verifies that a self-signed server certificate is a chain problem and makes the row an error.</summary>
    [Fact]
    public async Task Done_SelfSignedServerCertificate_ShowsTheChainProblem()
    {
        using var server = new TestTlsServer(TestPki.SelfSignedLeaf("selfsigned.example.test"), []);
        var result = await Scan(server);
        Assert.Contains(result.Analysis.Findings, f => f.Code == FindingCode.SelfSignedLeaf && f.Severity == Severity.Error);
        var row = new ScanListRowViewModel(server.Target);
        row.MarkDone(result, DateTimeOffset.UtcNow);
        Assert.Equal("Self-signed certificate", row.ChainText);
        Assert.True(row.HasChainProblem);
        Assert.Equal(Severity.Error, row.Severity);
    }

    /// <summary>Verifies that unfinished and failed rows show their state, with dashes for expiry and chain.</summary>
    [Fact]
    public void Failed_And_Waiting_States_HaveNeutralColumns()
    {
        var row = new ScanListRowViewModel("host:1");
        Assert.Equal(("Queued", ScanListRowState.Queued), (row.ResultText, row.State));
        row.MarkScanning(); Assert.Equal("Scanning…", row.ResultText);
        row.MarkCancelled(); Assert.Equal("Cancelled", row.ResultText); Assert.Equal(Severity.Info, row.Severity);
        Assert.PropertyChanged(row, nameof(row.IsError), () => row.MarkFailed("Connection refused."));
        Assert.Equal("Connection refused.", row.ResultText);
        Assert.Equal(("–", "–"), (row.ExpiresText, row.ChainText));
        Assert.Equal((0, 0), row.SortKey);
        Assert.True(row.CanOpen);
    }
}
