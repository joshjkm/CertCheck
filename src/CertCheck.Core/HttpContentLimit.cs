namespace CertCheck.Core;

/// <summary>Reads an HTTP response body without holding more than a set number of bytes in memory.</summary>
internal static class HttpContentLimit
{
    /// <summary>
    /// Reads the body, stopping as soon as it is larger than <paramref name="maxBytes"/>, also when the server sends no
    /// Content-Length (a chunked response from a proxy or captive portal can be endless).
    /// </summary>
    /// <param name="content">The response content.</param>
    /// <param name="maxBytes">The largest body size accepted, in bytes.</param>
    /// <param name="tooLarge">The exception message to use when the body is too large.</param>
    /// <param name="cancellationToken">A token to cancel the read.</param>
    /// <returns>The body bytes.</returns>
    /// <exception cref="InvalidDataException">
    /// The body is larger than <paramref name="maxBytes"/>; the message is <paramref name="tooLarge"/>.
    /// </exception>
    public static async Task<byte[]> ReadAsync(HttpContent content, int maxBytes, string tooLarge, CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength > maxBytes)
        {
            throw new InvalidDataException(tooLarge);
        }

        await using var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > maxBytes)
            {
                throw new InvalidDataException(tooLarge);
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }
}
