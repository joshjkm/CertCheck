using System.Net.Sockets;
using System.Runtime.InteropServices;
using CertCheck.Core.Certificates;
using CertCheck.Core.Interop;

namespace CertCheck.Core.Tls;

/// <summary>
/// Thrown when a TLS handshake fails, or when sending or receiving over a <see cref="TlsSession"/> fails.
/// </summary>
/// <param name="message">What went wrong.</param>
/// <param name="openSslErrors">The errors from OpenSSL's error queue (empty for socket failures).</param>
/// <param name="timedOut">Whether the peer didn't answer, or accept data, in time.</param>
public sealed class TlsHandshakeException(string message, IReadOnlyList<string> openSslErrors, bool timedOut = false) : Exception(message)
{
    /// <summary>Gets the errors from OpenSSL's error queue (empty for socket failures).</summary>
    public IReadOnlyList<string> OpenSslErrors { get; } = openSslErrors;

    /// <summary>Gets a value indicating whether the peer didn't answer, or accept data, in time.</summary>
    public bool TimedOut { get; } = timedOut;
}

/// <summary>
/// Drives an OpenSSL <c>SSL*</c> over a connected .NET <see cref="Socket"/> using a pair of memory BIOs, which keeps
/// socket handling portable (no OS file descriptors are handed to OpenSSL). All I/O is blocking.
/// </summary>
internal sealed unsafe class TlsSession : IDisposable
{
    private readonly SslHandle _ssl;
    /// <summary>The read BIO: bytes received from the socket are written here for OpenSSL to read.</summary>
    private readonly BioHandle _networkIn;
    /// <summary>The write BIO: OpenSSL's output, which <see cref="Flush"/> sends to the socket.</summary>
    private readonly BioHandle _networkOut;
    private readonly Socket _socket;

    /// <summary>Initializes a new instance of the <see cref="TlsSession"/> class on a connected socket.</summary>
    /// <param name="context">The OpenSSL context to create the session from.</param>
    /// <param name="socket">The connected socket; the session does not close it.</param>
    /// <param name="isServer">Whether this end accepts the handshake (server) rather than starting it (client).</param>
    /// <param name="serverName">The SNI name to send, or null for none (client only).</param>
    /// <param name="requestOcsp">Whether to ask the server to staple an OCSP response (client only).</param>
    /// <exception cref="OpenSslException">OpenSSL could not create the session or its BIOs.</exception>
    internal TlsSession(SslCtxHandle context, Socket socket, bool isServer, string? serverName, bool requestOcsp)
    {
        _socket = socket;
        _ssl = LibSsl.SSL_new(context);
        if (_ssl.IsInvalid)
        {
            throw OpenSslException.FromErrorQueue("Unable to create TLS session");
        }

        var readBio = LibCrypto.BIO_new_unowned(LibCrypto.BIO_s_mem());
        var writeBio = LibCrypto.BIO_new_unowned(LibCrypto.BIO_s_mem());
        if (readBio == 0 || writeBio == 0)
        {
            if (readBio != 0)
            {
                _ = LibCrypto.BIO_free(readBio);
            }

            if (writeBio != 0)
            {
                _ = LibCrypto.BIO_free(writeBio);
            }

            _ssl.Dispose();
            throw OpenSslException.FromErrorQueue("Unable to create BIOs");
        }

        // The SSL object takes ownership of both BIOs; keep non-owning handles for I/O.
        LibSsl.SSL_set_bio(_ssl, readBio, writeBio);
        _networkIn = new BioHandle(readBio, ownsHandle: false);
        _networkOut = new BioHandle(writeBio, ownsHandle: false);
        // BIO_set_mem_eof_return(-1): an empty read BIO means "retry" rather than end of file, so OpenSSL reports
        // SSL_ERROR_WANT_READ when it needs more data from the socket.
        LibCrypto.BIO_ctrl(_networkIn, LibCrypto.BIO_C_SET_BUF_MEM_EOF_RETURN, new CLong(-1), 0);

        if (isServer)
        {
            LibSsl.SSL_set_accept_state(_ssl);
            return;
        }

        if (!string.IsNullOrEmpty(serverName))
        {
            var name = Marshal.StringToCoTaskMemUTF8(serverName);
            try
            {
                // SSL_set_tlsext_host_name, which copies the string, so it can be freed straight after.
                LibSsl.SSL_ctrl(_ssl, LibSsl.SSL_CTRL_SET_TLSEXT_HOSTNAME, new CLong(LibSsl.TLSEXT_NAMETYPE_host_name), name);
            }
            finally
            {
                Marshal.FreeCoTaskMem(name);
            }
        }

        if (requestOcsp)
        {
            LibSsl.SSL_ctrl(_ssl, LibSsl.SSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE, new CLong(LibSsl.TLSEXT_STATUSTYPE_ocsp), 0);
        }

        LibSsl.SSL_set_connect_state(_ssl);
    }

    /// <summary>
    /// Gets the OpenSSL session, for reading the negotiated parameters and the peer's certificates.
    /// </summary>
    internal SslHandle Ssl => _ssl;

    /// <summary>Gets the negotiated protocol, e.g. TLSv1.3, once the handshake has completed.</summary>
    internal string? Protocol => MemoryBio.PtrToString(LibSsl.SSL_get_version(_ssl));

    /// <summary>Gets the negotiated cipher suite, or null when there is none.</summary>
    internal string? Cipher => LibSsl.SSL_get_current_cipher(_ssl) is var cipher and not 0 ? MemoryBio.PtrToString(LibSsl.SSL_CIPHER_get_name(cipher)) : null;

    /// <summary>
    /// Returns the certificates the server sent, in order; also after a handshake that failed later on. The caller
    /// disposes them.
    /// </summary>
    internal List<OsslCertificate> PeerCertificates()
    {
        var certificates = new List<OsslCertificate>();
        var chain = LibSsl.SSL_get_peer_cert_chain(_ssl);
        var count = chain == 0 ? 0 : LibCrypto.OPENSSL_sk_num(chain);
        for (var i = 0; i < count; i++)
        {
            certificates.Add(OsslCertificate.FromBorrowed(LibCrypto.OPENSSL_sk_value(chain, i)));
        }

        return certificates;
    }

    /// <summary>Runs the handshake to completion (blocking; honors socket timeouts and the token).</summary>
    /// <param name="cancellationToken">Checked before each step; it does not interrupt a pending receive.</param>
    /// <exception cref="TlsHandshakeException">
    /// The handshake failed, timed out or the peer closed the connection.
    /// </exception>
    internal void Handshake(CancellationToken cancellationToken)
    {
        var buffer = new byte[16 * 1024];
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            LibCrypto.ERR_clear_error();
            var result = LibSsl.SSL_do_handshake(_ssl);
            var error = result == 1 ? LibSsl.SSL_ERROR_NONE : LibSsl.SSL_get_error(_ssl, result);
            var errors = error is LibSsl.SSL_ERROR_SSL or LibSsl.SSL_ERROR_SYSCALL ? OpenSslException.DrainErrors() : [];

            Flush();
            if (result == 1)
            {
                return;
            }

            switch (error)
            {
                case LibSsl.SSL_ERROR_WANT_READ:
                    int received;
                    try
                    {
                        received = _socket.Receive(buffer);
                    }
                    catch (SocketException ex) when (ex.SocketErrorCode == SocketError.TimedOut)
                    {
                        throw new TlsHandshakeException("Timed out waiting for the server during the TLS handshake.", [], timedOut: true);
                    }
                    catch (SocketException ex)
                    {
                        throw new TlsHandshakeException($"The connection failed during the TLS handshake: {ex.Message}", []);
                    }

                    if (received == 0)
                    {
                        throw new TlsHandshakeException("The peer closed the connection during the TLS handshake.", []);
                    }

                    fixed (byte* p = buffer)
                    {
                        LibCrypto.BIO_write(_networkIn, p, received);
                    }

                    break;

                case LibSsl.SSL_ERROR_WANT_WRITE:
                    break;

                default:
                    var detail = errors.Count > 0
                        ? string.Join("; ", errors.Select(OpenSslException.Simplify))
                        : $"SSL error {error}";
                    throw new TlsHandshakeException($"TLS handshake failed: {detail}", errors);
            }
        }
    }

    /// <summary>Encrypts and sends application data (blocking).</summary>
    /// <param name="data">The data to send.</param>
    /// <param name="cancellationToken">Checked before each step; it does not interrupt a pending receive.</param>
    /// <exception cref="TlsHandshakeException">Sending failed, or the peer closed the connection.</exception>
    internal void Write(ReadOnlySpan<byte> data, CancellationToken cancellationToken)
    {
        var buffer = new byte[16 * 1024];
        while (!data.IsEmpty)
        {
            cancellationToken.ThrowIfCancellationRequested();
            LibCrypto.ERR_clear_error();
            int written;
            fixed (byte* p = data)
            {
                written = LibSsl.SSL_write(_ssl, p, data.Length);
            }

            if (written > 0)
            {
                data = data[written..];
                Flush();
                continue;
            }

            var error = LibSsl.SSL_get_error(_ssl, written);
            Flush();
            switch (error)
            {
                case LibSsl.SSL_ERROR_WANT_WRITE:
                    break;
                case LibSsl.SSL_ERROR_WANT_READ:
                    if (ReceiveIntoBio(buffer) == 0)
                    {
                        throw new TlsHandshakeException("The peer closed the connection.", []);
                    }

                    break;
                default:
                    throw Failure("Sending over TLS failed", error);
            }
        }
    }

    /// <summary>Reads decrypted application data (blocking).</summary>
    /// <param name="destination">The buffer to fill.</param>
    /// <param name="cancellationToken">Checked before each step; it does not interrupt a pending receive.</param>
    /// <returns>
    /// The number of bytes read, or 0 when the peer closes the connection (close_notify or end of stream).
    /// </returns>
    /// <exception cref="TlsHandshakeException">Receiving failed.</exception>
    internal int Read(Span<byte> destination, CancellationToken cancellationToken)
    {
        var buffer = new byte[16 * 1024];
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            LibCrypto.ERR_clear_error();
            int read;
            fixed (byte* p = destination)
            {
                read = LibSsl.SSL_read(_ssl, p, destination.Length);
            }

            if (read > 0)
            {
                return read;
            }

            var error = LibSsl.SSL_get_error(_ssl, read);
            Flush();
            switch (error)
            {
                case LibSsl.SSL_ERROR_ZERO_RETURN:
                    return 0;
                case LibSsl.SSL_ERROR_WANT_WRITE:
                    break;
                case LibSsl.SSL_ERROR_WANT_READ:
                    if (ReceiveIntoBio(buffer) == 0)
                    {
                        // Many servers close the socket without sending close_notify; this is treated as the end of the
                        // response.
                        LibCrypto.ERR_clear_error();
                        return 0;
                    }

                    break;
                default:
                    throw Failure("Receiving over TLS failed", error);
            }
        }
    }

    /// <summary>
    /// Receives from the socket into the read BIO; returns the number of bytes received, 0 when the peer closed the
    /// connection.
    /// </summary>
    private int ReceiveIntoBio(byte[] buffer)
    {
        int received;
        try
        {
            received = _socket.Receive(buffer);
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.TimedOut)
        {
            throw new TlsHandshakeException("Timed out waiting for the server.", [], timedOut: true);
        }
        catch (SocketException ex)
        {
            throw new TlsHandshakeException($"The connection failed: {ex.Message}", []);
        }

        if (received > 0)
        {
            fixed (byte* p = buffer)
            {
                LibCrypto.BIO_write(_networkIn, p, received);
            }
        }

        return received;
    }

    /// <summary>Builds the exception for a failed read or write from OpenSSL's error queue, draining it.</summary>
    private static TlsHandshakeException Failure(string what, int error)
    {
        var errors = OpenSslException.DrainErrors();
        var detail = errors.Count > 0 ? string.Join("; ", errors.Select(OpenSslException.Simplify)) : $"SSL error {error}";
        return new TlsHandshakeException($"{what}: {detail}", errors);
    }

    /// <summary>Sends everything OpenSSL has queued for the network.</summary>
    /// <exception cref="TlsHandshakeException">Sending to the peer failed.</exception>
    internal void Flush()
    {
        var pending = (int)LibCrypto.BIO_ctrl_pending(_networkOut);
        if (pending <= 0)
        {
            return;
        }

        var data = new byte[pending];
        fixed (byte* p = data)
        {
            var read = LibCrypto.BIO_read(_networkOut, p, pending);
            if (read > 0)
            {
                try
                {
                    _socket.Send(data, 0, read, SocketFlags.None);
                }
                catch (SocketException ex)
                {
                    throw new TlsHandshakeException($"Sending to the peer failed: {ex.Message}", [], ex.SocketErrorCode == SocketError.TimedOut);
                }
            }
        }
    }

    /// <summary>Sends close_notify to the peer, ignoring failures; the response is not awaited.</summary>
    internal void TryShutdown()
    {
        try
        {
            LibSsl.SSL_shutdown(_ssl);
            Flush();
        }
        catch (Exception ex) when (ex is TlsHandshakeException or ObjectDisposedException)
        {
            // The socket is disposed when a deadline or cancellation fires just after the last read.
        }

        LibCrypto.ERR_clear_error();
    }

    /// <summary>Frees the OpenSSL session and the BIOs it owns; the socket is not closed.</summary>
    public void Dispose() => _ssl.Dispose();
}
