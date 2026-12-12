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
