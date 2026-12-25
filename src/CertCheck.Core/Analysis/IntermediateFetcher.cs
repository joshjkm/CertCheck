using CertCheck.Core.Certificates;
using CertCheck.Core.Dns;

namespace CertCheck.Core.Analysis;

/// <summary>Downloads the content behind an AIA "CA Issuers" URL.</summary>
public interface IAiaDownloader
{
    /// <summary>Downloads the content behind <paramref name="uri"/>.</summary>
    /// <param name="uri">The AIA "CA Issuers" URL.</param>
    /// <param name="cancellationToken">Cancels the download.</param>
    /// <returns>The response body.</returns>
    Task<byte[]> DownloadAsync(Uri uri, CancellationToken cancellationToken);
}

/// <summary>
/// HTTP(S) downloader for AIA URLs with a size and time limit. Host names are resolved with CertCheck's own DNS client.
/// </summary>
public sealed class HttpAiaDownloader : IAiaDownloader, IDisposable
{
    /// <summary>The largest response accepted.</summary>
    private const int MaxBytes = 1024 * 1024;
    private readonly HttpClient _client;
    /// <summary>The time limit for each download, from the request to the end of the body.</summary>
    private readonly TimeSpan _timeout;

    /// <summary>Initializes a new instance of the <see cref="HttpAiaDownloader"/> class.</summary>
    /// <param name="timeout">The time limit for each download, or null for 15 seconds.</param>
    /// <param name="resolver">Resolves host names (default: <see cref="SystemDnsResolver.Shared"/>).</param>
    public HttpAiaDownloader(TimeSpan? timeout = null, IDnsResolver? resolver = null)
    {
        // HttpClient's own timeout ends at the response headers (ResponseHeadersRead), so DownloadAsync limits the time.
        _timeout = timeout ?? TimeSpan.FromSeconds(15);
        _client = new HttpClient(DnsHttpHandler.Create(resolver)) { Timeout = Timeout.InfiniteTimeSpan };
        _client.DefaultRequestHeaders.UserAgent.ParseAdd(ProductInfo.UserAgent);
    }

    /// <summary>Downloads the content behind an http or https AIA URL, up to 1 MB.</summary>
    /// <param name="uri">The AIA "CA Issuers" URL.</param>
    /// <param name="cancellationToken">Cancels the download.</param>
    /// <returns>The response body.</returns>
    /// <exception cref="NotSupportedException"><paramref name="uri"/> is not an http or https URL.</exception>
    /// <exception cref="HttpRequestException">
    /// The request failed, or the server answered with an error status.
    /// </exception>
    /// <exception cref="InvalidDataException">The response is larger than 1 MB.</exception>
    /// <exception cref="TimeoutException">The complete response did not arrive within the time limit.</exception>
    public async Task<byte[]> DownloadAsync(Uri uri, CancellationToken cancellationToken)
    {
        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
        {
            throw new NotSupportedException($"Only http and https AIA URLs are supported ({uri.Scheme}).");
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(_timeout);
        try
        {
            using var response = await _client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            return await HttpContentLimit.ReadAsync(response.Content, MaxBytes, "The AIA response is too large.", deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"No complete response within {_timeout.TotalSeconds:0.###} seconds.");
        }
    }

    /// <inheritdoc />
    public void Dispose() => _client.Dispose();
}

/// <summary>Result of <see cref="IntermediateFetcher.FetchAsync"/>.</summary>
/// <param name="Certificates">The downloaded issuer certificates, nearest issuer first; the caller owns them.</param>
/// <param name="ReachedTrustedRoot">A value indicating whether the downloaded chain now ends at a trusted root.</param>
/// <param name="Log">The human-readable progress and error messages.</param>
public sealed record FetchResult(IReadOnlyList<OsslCertificate> Certificates, bool ReachedTrustedRoot, IReadOnlyList<string> Log);

/// <summary>
/// Completes a chain by following Authority Information Access "CA Issuers" URLs, verifying with OpenSSL
/// that every downloaded certificate really issued the certificate below it.
/// </summary>
/// <param name="downloader">Downloads the content behind AIA URLs.</param>
/// <param name="trustStore">The trusted roots at which fetching stops.</param>
public sealed class IntermediateFetcher(IAiaDownloader downloader, ITrustStore trustStore)
{
    /// <summary>The most issuers downloaded for one chain.</summary>
    private const int MaxHops = 5;

    /// <summary>
    /// Downloads the missing issuers above <paramref name="start"/>, following AIA "CA Issuers" URLs up to a
    /// self-signed root or a certificate issued by a trusted root, or until no issuer can be downloaded. A trusted root
    /// is never added.
    /// </summary>
    /// <param name="start">
    /// The certificate whose issuer is missing (the last certificate of the incomplete chain).
    /// </param>
    /// <param name="cancellationToken">Cancels the downloads and the operating system's root lookup.</param>
    /// <returns>The downloaded certificates, whether they reach a trusted root, and a log.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public async Task<FetchResult> FetchAsync(OsslCertificate start, CancellationToken cancellationToken = default)
    {
        var downloaded = new List<OsslCertificate>();
        var log = new List<string>();
        var current = start;

        for (var hop = 0; hop < MaxHops; hop++)
        {
            if (current.Info.IsSelfSigned)
            {
                log.Add($"Reached self-signed root '{current.Info.DisplayName}'.");
                return new FetchResult(downloaded, IsTrustedRoot(current, cancellationToken), log);
            }

            var trusted = trustStore.FindIssuer(current);
            if (trusted is not null)
            {
                log.Add($"'{current.Info.DisplayName}' is issued by trusted root '{trusted.Info.DisplayName}'.");
                return new FetchResult(downloaded, true, log);
            }

            if (current.Info.CaIssuerUrls.Count == 0)
            {
                log.Add($"'{current.Info.DisplayName}' has no AIA 'CA Issuers' URL; its issuer '{current.Info.IssuerDisplayName}' must be obtained from the CA.");
                return new FetchResult(downloaded, false, log);
            }

            OsslCertificate? issuer = null;
            foreach (var url in current.Info.CaIssuerUrls)
            {
                if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
                {
                    log.Add($"Skipping invalid URL '{url}'.");
                    continue;
                }

                try
                {
                    log.Add($"Downloading {uri} …");
                    var content = await downloader.DownloadAsync(uri, cancellationToken).ConfigureAwait(false);
                    var candidates = ParseAny(content);
                    issuer = ChooseIssuer(current, candidates);
                    foreach (var other in candidates.Where(c => !ReferenceEquals(c, issuer)))
                    {
                        other.Dispose();
                    }

                    if (issuer is null)
                    {
                        log.Add($"No certificate from {uri} verifies the signature of '{current.Info.DisplayName}'.");
                        continue;
                    }

                    log.Add($"Found issuer '{issuer.Info.DisplayName}' (signature verified).");
                    break;
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    log.Add($"Download from {uri} failed: {ex.Message}");
                }
            }

            if (issuer is null)
            {
                return new FetchResult(downloaded, false, log);
            }

            if (IsTrustedRoot(issuer, cancellationToken))
            {
                // Never add a root that the client already trusts.
                log.Add($"'{issuer.Info.DisplayName}' is a trusted root on this computer.");
                issuer.Dispose();
                return new FetchResult(downloaded, true, log);
            }

            downloaded.Add(issuer);
            current = issuer;
        }

        log.Add("Stopped after too many hops.");
        return new FetchResult(downloaded, false, log);
    }

    /// <summary>
    /// Returns the certificate that issued <paramref name="certificate"/>, or null. Of several versions (same name and
    /// key, e.g. renewed), the first that is currently valid, else the one that expires last.
    /// </summary>
    private static OsslCertificate? ChooseIssuer(OsslCertificate certificate, List<OsslCertificate> candidates)
    {
        var now = DateTimeOffset.UtcNow;
        var issuers = candidates.Where(c => certificate.CheckIssuedBy(c).IsIssuer).ToList();
        return issuers.FirstOrDefault(c => c.Info.GetValidity(now) is not (ValidityState.Expired or ValidityState.NotYetValid))
            ?? issuers.MaxBy(c => c.Info.NotAfter);
    }

    /// <summary>
    /// Returns whether <paramref name="certificate"/> is a loaded trusted root, or a self-signed root the operating
    /// system trusts (Windows fetches it on demand).
    /// </summary>
    private bool IsTrustedRoot(OsslCertificate certificate, CancellationToken cancellationToken) =>
        trustStore.Contains(certificate) ||
        (certificate.Info.IsSelfSigned && trustStore.TryAddSystemRoot(certificate, cancellationToken) && trustStore.Contains(certificate));

    /// <summary>Parses DER, PEM or PKCS#7 content into certificates.</summary>
    /// <param name="content">The content, e.g. the body of an AIA response.</param>
    /// <returns>The certificates, which the caller owns; an empty list when the content has none.</returns>
    public static List<OsslCertificate> ParseAny(byte[] content)
    {
        var pkcs7 = Pkcs7Certificates.Load(content);
        if (pkcs7.Count > 0)
        {
            return pkcs7;
        }

        try
        {
            return OsslCertificate.LoadAll(content).ToList();
        }
        catch (Exception ex) when (ex is Interop.OpenSslException or FormatException)
        {
            return [];
        }
    }
}
