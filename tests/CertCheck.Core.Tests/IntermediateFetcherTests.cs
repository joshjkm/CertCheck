using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests;

/// <summary>Tests for <see cref="IntermediateFetcher"/>, which downloads missing issuers from AIA URLs.</summary>
public class IntermediateFetcherTests
{
    private static readonly StandardPki Pki = StandardPki.Instance;

    /// <summary>
    /// An <see cref="IAiaDownloader"/> that serves canned responses by URL and fails any other request with a 404.
    /// </summary>
    /// <param name="responses">Response bodies keyed by absolute URL.</param>
    private sealed class FakeDownloader(Dictionary<string, byte[]> responses) : IAiaDownloader
    {
        /// <summary>Gets the URLs requested so far, in order.</summary>
        public List<Uri> Requested { get; } = [];

        /// <inheritdoc />
        public Task<byte[]> DownloadAsync(Uri uri, CancellationToken cancellationToken)
        {
            Requested.Add(uri);
            return responses.TryGetValue(uri.ToString(), out var data)
                ? Task.FromResult(data)
                : throw new HttpRequestException("404 Not Found");
        }
    }

    /// <summary>
    /// Verifies that the missing intermediate is downloaded and fetching stops once its issuer is a trusted root.
    /// </summary>
    [Fact]
    public async Task FetchesMissingIntermediateAndStopsAtTrustedRoot()
    {
        var downloader = new FakeDownloader(new() { ["http://aia.test.invalid/issuing.crt"] = Pki.Intermediate.Certificate.RawData });
        using var leaf = Pki.Leaf.ToOssl();

        using var trustStore = Pki.TrustStore();
        var result = await new IntermediateFetcher(downloader, trustStore).FetchAsync(leaf, TestContext.Current.CancellationToken);
        using var fetched = new FetchedCertificates(result);

        var intermediate = Assert.Single(result.Certificates);
        Assert.Equal(Pki.Intermediate.Sha256, intermediate.Sha256Fingerprint);
        Assert.True(result.ReachedTrustedRoot);
        Assert.Single(downloader.Requested);
    }

    /// <summary>
    /// Verifies that AIA URLs are followed up to a self-signed root, accepting PEM and PKCS#7 responses.
    /// </summary>
    [Fact]
    public async Task FollowsAiaUntilARootAndAcceptsPkcs7()
    {
        var p7c = new X509Certificate2Collection { Pki.Root.Certificate }.Export(X509ContentType.Pkcs7)!;
        var downloader = new FakeDownloader(new()
        {
            ["http://aia.test.invalid/issuing.crt"] = System.Text.Encoding.ASCII.GetBytes(Pki.Intermediate.CertPem),
            ["http://aia.test.invalid/root.crt"] = p7c,
        });
        using var leaf = Pki.Leaf.ToOssl();

        using var trustStore = InMemoryTrustStore.Empty;
        var result = await new IntermediateFetcher(downloader, trustStore).FetchAsync(leaf, TestContext.Current.CancellationToken);
        using var fetched = new FetchedCertificates(result);

        Assert.Equal([Pki.Intermediate.Sha256, Pki.Root.Sha256], result.Certificates.Select(c => c.Sha256Fingerprint));
        Assert.False(result.ReachedTrustedRoot);
    }

    /// <summary>
    /// Verifies that of several versions of the issuer in one download, a currently valid one is used, wherever it is in
    /// the file.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SeveralVersionsOfTheIssuer_UsesTheCurrentOne(bool expiredFirst)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow;
        var expired = TestPki.Intermediate(Pki.Root, "Renewed CA", notBefore: now.AddYears(-5), notAfter: now.AddDays(-30), reuseKey: key);
        var current = TestPki.Intermediate(Pki.Root, "Renewed CA", reuseKey: key);
        var bundle = expiredFirst ? expired.CertPem + "\n" + current.CertPem : current.CertPem + "\n" + expired.CertPem;
        var downloader = new FakeDownloader(new() { ["http://aia.test.invalid/renewed.crt"] = System.Text.Encoding.ASCII.GetBytes(bundle) });
        using var leaf = TestPki.Leaf(current, "www.example.test", rsa: false, caIssuersUrl: "http://aia.test.invalid/renewed.crt").ToOssl();

        using var trustStore = Pki.TrustStore();
        var result = await new IntermediateFetcher(downloader, trustStore).FetchAsync(leaf, TestContext.Current.CancellationToken);
        using var fetched = new FetchedCertificates(result);

        Assert.Equal(current.Sha256, Assert.Single(result.Certificates).Sha256Fingerprint);
        Assert.True(result.ReachedTrustedRoot);
    }

    /// <summary>Verifies that an expired issuer is still used when the download has no other.</summary>
    [Fact]
    public async Task OnlyAnExpiredIssuer_IsUsed()
    {
        var now = DateTimeOffset.UtcNow;
        var expired = TestPki.Intermediate(Pki.Root, "Expired CA", notBefore: now.AddYears(-5), notAfter: now.AddDays(-30));
        var downloader = new FakeDownloader(new() { ["http://aia.test.invalid/expired.crt"] = expired.Certificate.RawData });
        using var leaf = TestPki.Leaf(expired, "www.example.test", rsa: false, caIssuersUrl: "http://aia.test.invalid/expired.crt").ToOssl();

        using var trustStore = Pki.TrustStore();
        var result = await new IntermediateFetcher(downloader, trustStore).FetchAsync(leaf, TestContext.Current.CancellationToken);
        using var fetched = new FetchedCertificates(result);

        Assert.Equal(expired.Sha256, Assert.Single(result.Certificates).Sha256Fingerprint);
    }

    /// <summary>
    /// Verifies that a downloaded certificate with the issuer's name but a different key is rejected.
    /// </summary>
    [Fact]
    public async Task RejectsCertificatesThatDidNotSign()
    {
        var impostor = TestPki.Intermediate(Pki.Root, "CertCheck Test Issuing CA");
        var downloader = new FakeDownloader(new() { ["http://aia.test.invalid/issuing.crt"] = impostor.Certificate.RawData });
        using var leaf = Pki.Leaf.ToOssl();

        using var trustStore = Pki.TrustStore();
        var result = await new IntermediateFetcher(downloader, trustStore).FetchAsync(leaf, TestContext.Current.CancellationToken);
        using var fetched = new FetchedCertificates(result);

        Assert.Empty(result.Certificates);
        Assert.Contains(result.Log, l => l.Contains("verifies the signature"));
    }

    /// <summary>Verifies that a failed download is reported in the log.</summary>
    [Fact]
    public async Task ReportsDownloadFailures()
    {
        using var leaf = Pki.Leaf.ToOssl();

        using var trustStore = Pki.TrustStore();
        var result = await new IntermediateFetcher(new FakeDownloader([]), trustStore).FetchAsync(leaf, TestContext.Current.CancellationToken);
        using var fetched = new FetchedCertificates(result);

        Assert.Empty(result.Certificates);
        Assert.Contains(result.Log, l => l.Contains("failed"));
    }

    /// <summary>Verifies that a certificate without an AIA CA Issuers URL is explained in the log.</summary>
    [Fact]
    public async Task CertificateWithoutAia_ExplainsWhatToDo()
    {
        var leaf = TestPki.Leaf(Pki.Intermediate, "noaia.example.test", rsa: false);
        using var ossl = leaf.ToOssl();

        using var trustStore = Pki.TrustStore();
        var result = await new IntermediateFetcher(new FakeDownloader([]), trustStore).FetchAsync(ossl, TestContext.Current.CancellationToken);
        using var fetched = new FetchedCertificates(result);

        Assert.Empty(result.Certificates);
        Assert.Contains(result.Log, l => l.Contains("no AIA"));
    }

    /// <summary>
    /// Verifies that <see cref="HttpAiaDownloader"/> refuses URLs that are not HTTP or HTTPS, such as LDAP.
    /// </summary>
    [Fact]
    public async Task HttpDownloader_RejectsNonHttpSchemes()
    {
        using var downloader = new HttpAiaDownloader();

        await Assert.ThrowsAsync<NotSupportedException>(() => downloader.DownloadAsync(new Uri("ldap://example.test/cn=ca"), CancellationToken.None));
    }

    /// <summary>
    /// Verifies that the time limit covers the whole download: a server that keeps the body trickling in is given up on,
    /// and the caller's own cancellation is still reported as cancellation.
    /// </summary>
    [Fact]
    public async Task HttpDownloader_BodyThatNeverEnds_IsStoppedByTheTimeout()
    {
        using var server = new TricklingServer("HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n"u8.ToArray());
        var url = new Uri($"http://{server.Target}/ca.crt");
        var ct = TestContext.Current.CancellationToken;

        using var downloader = new HttpAiaDownloader(TimeSpan.FromSeconds(1));
        var error = await Assert.ThrowsAsync<TimeoutException>(() => downloader.DownloadAsync(url, ct).WaitAsync(TimeSpan.FromSeconds(10), ct));
        Assert.Contains("within 1 seconds", error.Message);

        using var patient = new HttpAiaDownloader(TimeSpan.FromSeconds(30));
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cancel.CancelAfter(TimeSpan.FromMilliseconds(300));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => patient.DownloadAsync(url, cancel.Token).WaitAsync(TimeSpan.FromSeconds(10), ct));
    }

    /// <summary>Disposes the certificates a fetch returned when the test ends.</summary>
    /// <param name="result">The fetch result whose certificates are disposed.</param>
    private sealed class FetchedCertificates(FetchResult result) : IDisposable
    {
        /// <inheritdoc />
        public void Dispose()
        {
            foreach (var certificate in result.Certificates)
            {
                certificate.Dispose();
            }
        }
    }
}
