using System.Net.Http.Headers;
using CertCheck.Core.Dns;

namespace CertCheck.Core.Revocation;

/// <summary>Network access for revocation checks, the only part that is not done by OpenSSL.</summary>
public interface IRevocationTransport
{
    /// <summary>POSTs a DER encoded OCSP request and returns the DER encoded response.</summary>
    /// <param name="responder">The OCSP responder's URL.</param>
    /// <param name="request">The DER encoded request.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The response body.</returns>
    Task<byte[]> PostOcspAsync(Uri responder, byte[] request, CancellationToken cancellationToken);

    /// <summary>Downloads a CRL (DER or PEM).</summary>
    /// <param name="location">The CRL's URL.</param>
    /// <param name="cancellationToken">Cancels the download.</param>
    /// <returns>The CRL as downloaded.</returns>
    Task<byte[]> GetCrlAsync(Uri location, CancellationToken cancellationToken);
}

/// <summary>
/// HTTP and HTTPS transport for OCSP and CRLs. Uses the system proxy with the signed-in user's credentials, which most
/// corporate networks require for outbound requests. Host names are resolved with CertCheck's own DNS client.
/// </summary>
public sealed class HttpRevocationTransport : IRevocationTransport, IDisposable
{
    /// <summary>The largest OCSP response accepted, in bytes.</summary>
    public const int MaxOcspResponseBytes = 1024 * 1024;
    /// <summary>The largest CRL accepted, in bytes.</summary>
    public const int MaxCrlBytes = 64 * 1024 * 1024;

    private readonly HttpClient _client;

    /// <summary>Initializes a new instance of the <see cref="HttpRevocationTransport"/> class.</summary>
    /// <param name="resolver">Resolves host names (default: <see cref="SystemDnsResolver.Shared"/>).</param>
    public HttpRevocationTransport(IDnsResolver? resolver = null)
    {
        // DnsHttpHandler sets up the system proxy with the user's credentials.
        var handler = DnsHttpHandler.Create(resolver);
        handler.PooledConnectionLifetime = TimeSpan.FromMinutes(5);
        _client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        _client.DefaultRequestHeaders.UserAgent.ParseAdd(ProductInfo.UserAgent);
    }

    /// <summary>Gets the timeout for one OCSP request, including reading the response.</summary>
    public TimeSpan OcspTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Gets the timeout for one CRL download, including reading the CRL.</summary>
    public TimeSpan CrlTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// POSTs a DER encoded OCSP request and returns the DER encoded response, within <see cref="OcspTimeout"/> and
    /// <see cref="MaxOcspResponseBytes"/>.
    /// </summary>
    /// <param name="responder">The OCSP responder's URL.</param>
    /// <param name="request">The DER encoded request.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The response body.</returns>
    /// <exception cref="NotSupportedException">The URL is not HTTP or HTTPS.</exception>
    /// <exception cref="HttpRequestException">The request failed or the responder answered with an error
    /// status.</exception>
    /// <exception cref="InvalidDataException">The response exceeds <see cref="MaxOcspResponseBytes"/>.</exception>
    /// <exception cref="TimeoutException">No complete response arrived within the timeout.</exception>
    public async Task<byte[]> PostOcspAsync(Uri responder, byte[] request, CancellationToken cancellationToken)
    {
        EnsureHttp(responder);
        using var message = new HttpRequestMessage(HttpMethod.Post, responder)
        {
            Content = new ByteArrayContent(request) { Headers = { ContentType = new MediaTypeHeaderValue("application/ocsp-request") } },
        };
        message.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/ocsp-response"));
        return await SendAsync(message, OcspTimeout, MaxOcspResponseBytes, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Downloads a CRL (DER or PEM), within <see cref="CrlTimeout"/> and <see cref="MaxCrlBytes"/>.</summary>
    /// <param name="location">The CRL's URL.</param>
    /// <param name="cancellationToken">Cancels the download.</param>
    /// <returns>The CRL as downloaded.</returns>
    /// <exception cref="NotSupportedException">The URL is not HTTP or HTTPS.</exception>
    /// <exception cref="HttpRequestException">The download failed or the server answered with an error
    /// status.</exception>
    /// <exception cref="InvalidDataException">The CRL is larger than <see cref="MaxCrlBytes"/>.</exception>
    /// <exception cref="TimeoutException">The complete CRL did not arrive within the timeout.</exception>
    public async Task<byte[]> GetCrlAsync(Uri location, CancellationToken cancellationToken)
    {
        EnsureHttp(location);
        using var message = new HttpRequestMessage(HttpMethod.Get, location);
        return await SendAsync(message, CrlTimeout, MaxCrlBytes, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Sends a request and reads the body, up to <paramref name="maxBytes"/>, within <paramref name="timeout"/>; a
    /// timeout is reported as a <see cref="TimeoutException"/>, the caller's cancellation as cancellation.
    /// </summary>
    private async Task<byte[]> SendAsync(HttpRequestMessage message, TimeSpan timeout, int maxBytes, CancellationToken cancellationToken)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);
        try
        {
            using var response = await _client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                throw new HttpRequestException($"HTTP {(int)response.StatusCode} {response.ReasonPhrase}".TrimEnd(), null, response.StatusCode);
            }

            return await HttpContentLimit.ReadAsync(response.Content, maxBytes, $"The response is larger than {maxBytes / 1024 / 1024} MB.", cts.Token)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"No response within {timeout.TotalSeconds:0} seconds.");
        }
    }

    /// <summary>Throws <see cref="NotSupportedException"/> for a URL that is not HTTP or HTTPS.</summary>
    private static void EnsureHttp(Uri uri)
    {
        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
        {
            throw new NotSupportedException($"{uri.Scheme.ToUpperInvariant()} addresses are not supported; only HTTP and HTTPS.");
        }
    }

    /// <inheritdoc />
    public void Dispose() => _client.Dispose();
}
