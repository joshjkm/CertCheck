using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;
using CertCheck.Core.Interop;
using CertCheck.Core.Tls;

namespace CertCheck.Core.Tests.Infrastructure;

/// <summary>
/// A minimal OpenSSL TLS server on 127.0.0.1 that sends exactly the configured certificate chain, in the
/// configured order (so tests can simulate misconfigured servers).
/// </summary>
public sealed class TestTlsServer : IDisposable
{
    private readonly TcpListener _listener;
    private readonly SslCtxHandle _context;
    private readonly CancellationTokenSource _stop = new();
    /// <summary>The accept loop's thread, waited for on dispose.</summary>
    private readonly Thread _loop;
    /// <summary>The OpenSSL certificates the context uses, disposed with the server.</summary>
    private readonly List<OsslCertificate> _owned = [];
    private readonly byte[]? _ocspStaple;
    /// <summary>A handle to this server, passed to OpenSSL as the status callback's argument.</summary>
    private GCHandle _self;

    /// <summary>
    /// Initializes a new instance of the <see cref="TestTlsServer"/> class and starts accepting connections.
    /// </summary>
    /// <param name="leaf">The server certificate, with its key.</param>
    /// <param name="sentChain">The certificates to send after <paramref name="leaf"/>, exactly in this order.</param>
    /// <param name="minVersion">
    /// The lowest protocol version to accept, as an OpenSSL version constant such as
    /// <see cref="LibSsl.TLS1_2_VERSION"/>, or null for the lowest the library supports. Below TLS 1.2 the security
    /// level is lowered to 0 so the old protocols and their ciphers work.
    /// </param>
    /// <param name="maxVersion">
    /// The highest protocol version to accept, as an OpenSSL version constant, or null for the highest the library
    /// supports.
    /// </param>
    /// <param name="ocspStaple">The DER OCSP response to staple when the client asks for one, or null.</param>
    /// <param name="smtp">
    /// When set, every connection first runs this plain-text SMTP dialogue, and upgrades to TLS only after answering
    /// STARTTLS with 220.
    /// </param>
    /// <param name="address">
    /// The IPv4 address to listen on (default 127.0.0.1); any 127.x.x.x address works, so several servers can share
    /// one <paramref name="port"/>.
    /// </param>
    /// <param name="port">The port to listen on; 0 picks a free one.</param>
    public TestTlsServer(TestCert leaf, IEnumerable<TestCert> sentChain, int? minVersion = null, int? maxVersion = null, byte[]? ocspStaple = null,
        SmtpScript? smtp = null, IPAddress? address = null, int port = 0)
    {
        _context = LibSsl.SSL_CTX_new(LibSsl.TLS_server_method());
        _ocspStaple = ocspStaple;
        Smtp = smtp;
        if (ocspStaple is not null)
        {
            _self = GCHandle.Alloc(this);
            unsafe
            {
                LibSsl.SSL_CTX_callback_ctrl(_context, LibSsl.SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB,
                    (nint)(delegate* unmanaged[Cdecl]<nint, nint, int>)&StatusCallback);
            }

            LibSsl.SSL_CTX_ctrl(_context, LibSsl.SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG, new CLong(0), GCHandle.ToIntPtr(_self));
        }

        if (minVersion is not null || maxVersion is not null)
        {
            if (minVersion < LibSsl.TLS1_2_VERSION)
            {
                LibSsl.SSL_CTX_set_security_level(_context, 0);
                LibSsl.SSL_CTX_set_cipher_list(_context, "ALL:@SECLEVEL=0");
            }

            LibSsl.SSL_CTX_ctrl(_context, LibSsl.SSL_CTRL_SET_MIN_PROTO_VERSION, new CLong(minVersion ?? 0), 0);
            LibSsl.SSL_CTX_ctrl(_context, LibSsl.SSL_CTRL_SET_MAX_PROTO_VERSION, new CLong(maxVersion ?? 0), 0);
        }

        using var key = leaf.ToOsslKey();
        var certificate = leaf.ToOssl();
        _owned.Add(certificate);
        if (LibSsl.SSL_CTX_use_certificate(_context, certificate.Handle) != 1 || LibSsl.SSL_CTX_use_PrivateKey(_context, key.Handle) != 1)
        {
            throw OpenSslException.FromErrorQueue("Test server certificate setup failed");
        }

        foreach (var chainCert in sentChain)
        {
            var ossl = chainCert.ToOssl();
            _owned.Add(ossl);

            // SSL_CTX_add1_chain_cert, a macro over SSL_CTX_ctrl.
            if (LibSsl.SSL_CTX_ctrl(_context, LibSsl.SSL_CTRL_CHAIN_CERT, new CLong(1), ossl.Handle.DangerousGetHandle()).Value != 1)
            {
                throw OpenSslException.FromErrorQueue("Test server chain setup failed");
            }
        }

        _listener = new TcpListener(address ?? IPAddress.Loopback, port);
        try
        {
            _listener.Start();
        }
        catch
        {
            // E.g. the port is taken on this address: release what was set up, so the caller can retry.
            _context.Dispose();
            if (_self.IsAllocated)
            {
                _self.Free();
            }

            _owned.ForEach(c => c.Dispose());
            _stop.Dispose();
            throw;
        }

        _loop = ServerThread.Start("TestTlsServer accept", AcceptLoop);
    }

    /// <summary>Gets the port the server listens on.</summary>
    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    /// <summary>Gets the server's address and port as typed in CertCheck, e.g. <c>127.0.0.1:50123</c>.</summary>
    public string Target => $"{((IPEndPoint)_listener.LocalEndpoint).Address}:{Port}";

    /// <summary>
    /// The number of completed TLS handshakes; a field so it can be incremented with <see cref="Interlocked"/>.
    /// </summary>
    public int HandshakesCompleted;

    /// <summary>Gets the SMTP dialogue run before TLS, or null for a plain TLS server.</summary>
    public SmtpScript? Smtp { get; }

    /// <summary>OpenSSL's status_request callback: hands the configured OCSP response to the handshake.</summary>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int StatusCallback(nint ssl, nint arg)
    {
        try
        {
            var staple = ((TestTlsServer)GCHandle.FromIntPtr(arg).Target!)._ocspStaple!;

            // SSL_set_tlsext_status_ocsp_resp takes ownership of the buffer, which must come from OPENSSL_malloc.
            var buffer = LibCrypto.CRYPTO_malloc((nuint)staple.Length, 0, 0);
            Marshal.Copy(staple, 0, buffer, staple.Length);
            LibSsl.SSL_ctrl_raw(ssl, LibSsl.SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP, new CLong(staple.Length), buffer);
            return LibSsl.SSL_TLSEXT_ERR_OK;
        }
        catch (Exception)
        {
            return LibSsl.SSL_TLSEXT_ERR_NOACK;
        }
    }

    /// <summary>
    /// Accepts connections until the server stops (<see cref="Dispose"/> stops the listener, which ends the wait),
    /// serving each on its own thread (see <see cref="ServerThread"/>).
    /// </summary>
    private void AcceptLoop()
    {
        while (!_stop.IsCancellationRequested)
        {
            Socket socket;
            try
            {
                socket = _listener.AcceptSocket();
            }
            catch (Exception)
            {
                return;
            }

            ServerThread.Start("TestTlsServer connection", () => Serve(socket));
        }
    }

    /// <summary>
    /// Serves one connection: runs the SMTP dialogue if there is one, completes the TLS handshake, then closes the
    /// server's side and reads until the client hangs up.
    /// </summary>
    private void Serve(Socket socket)
    {
        using (socket)
        {
            socket.ReceiveTimeout = 5000;
            socket.SendTimeout = 5000;
            try
            {
                if (Smtp is not null && !RunSmtp(socket, Smtp))
                {
                    return;
                }

                using var session = new TlsSession(_context, socket, isServer: true, null, false);
                session.Handshake(_stop.Token);
                Interlocked.Increment(ref HandshakesCompleted);
                socket.Shutdown(SocketShutdown.Send);
                var buffer = new byte[4096];
                while (socket.Receive(buffer) > 0)
                {
                }
            }
            catch (Exception)
            {
                // Handshake failures are expected when tests probe for protocol versions the server refuses.
            }
        }
    }

    /// <summary>Runs the plain-text SMTP dialogue of <paramref name="smtp"/> on <paramref name="socket"/>.</summary>
    /// <param name="socket">The client connection.</param>
    /// <param name="smtp">The dialogue to run.</param>
    /// <returns>
    /// true when the client sent STARTTLS and was told to go ahead (220); false when the session ended without an
    /// upgrade.
    /// </returns>
    private bool RunSmtp(Socket socket, SmtpScript smtp)
    {
        socket.NoDelay = true;
        if (smtp.SilentGreeting)
        {
            // Say nothing until the client gives up.
            var sink = new byte[256];
            while (!_stop.IsCancellationRequested && socket.Receive(sink) > 0)
            {
            }

            return false;
        }

        var greeting = smtp.CountGreeting() > 1 && smtp.LaterGreeting is { } later ? later : smtp.Greeting;
        SendReply(socket, smtp, greeting);
        while (!_stop.IsCancellationRequested)
        {
            var command = ReadCommand(socket);
            if (command is null)
            {
                return false;
            }

            smtp.Record(command);
            switch (command.Split(' ', 2)[0].ToUpperInvariant())
            {
                case "EHLO":
                    if (smtp.EndlessReply)
                    {
                        SendEndlessReply(socket);
                        return false;
                    }

                    if (smtp.EhloReply is { } ehloReply)
                    {
                        SendReply(socket, smtp, ehloReply);
                        break;
                    }

                    string[] lines = ["mail.test", .. smtp.Capabilities];
                    SendReply(socket, smtp, string.Join("\r\n", lines.Select((line, i) => (i == lines.Length - 1 ? "250 " : "250-") + line)));
                    break;
                case "STARTTLS":
                    SendReply(socket, smtp, smtp.StartTlsReply);
                    if (smtp.StartTlsReply.StartsWith("220", StringComparison.Ordinal))
                    {
                        return true;
                    }

                    break;
                case "QUIT":
                    SendReply(socket, smtp, "221 mail.test closing connection");
                    return false;
                default:
                    SendReply(socket, smtp, "502 Command not implemented");
                    break;
            }
        }

        return false;
    }

    /// <summary>
    /// Reads one CRLF-terminated command a byte at a time, so nothing after it (e.g. a ClientHello) is consumed.
    /// </summary>
    /// <param name="socket">The client connection.</param>
    /// <returns>
    /// The command without its line ending, or null when the connection closed or the line is longer than 4096 bytes.
    /// </returns>
    private static string? ReadCommand(Socket socket)
    {
        var line = new List<byte>();
        var one = new byte[1];
        while (line.Count < 4096)
        {
            if (socket.Receive(one) == 0)
            {
                return null;
            }

            if (one[0] == (byte)'\n')
            {
                return Encoding.ASCII.GetString([.. line]).TrimEnd('\r');
            }

            line.Add(one[0]);
        }

        return null;
    }

    /// <summary>
    /// Sends <paramref name="reply"/> and a CRLF, one byte at a time if <paramref name="smtp"/> asks for that.
    /// </summary>
    private static void SendReply(Socket socket, SmtpScript smtp, string reply)
    {
        var bytes = Encoding.ASCII.GetBytes(reply + "\r\n");
        if (!smtp.SplitWritesIntoBytes)
        {
            socket.Send(bytes);
            return;
        }

        for (var i = 0; i < bytes.Length; i++)
        {
            socket.Send(bytes, i, 1, SocketFlags.None);
            Thread.Sleep(1);
        }
    }

    /// <summary>Sends a multi-line EHLO reply that never ends, until the client hangs up or the server stops.</summary>
    private void SendEndlessReply(Socket socket)
    {
        socket.Send("250-mail.test\r\n"u8.ToArray());
        var line = Encoding.ASCII.GetBytes("250-X-ENDLESS-" + new string('x', 50) + "\r\n");
        while (!_stop.IsCancellationRequested)
        {
            socket.Send(line);
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _stop.Cancel();
        _listener.Stop();
        _loop.Join(TimeSpan.FromSeconds(5));
        _context.Dispose();
        if (_self.IsAllocated)
        {
            _self.Free();
        }

        _owned.ForEach(c => c.Dispose());
        _stop.Dispose();
    }
}

/// <summary>
/// The plain-text SMTP dialogue a <see cref="TestTlsServer"/> runs on each connection before it upgrades to TLS
/// (STARTTLS), and a record of what the client sent. Use a new script per server: a copy made with <c>with</c> shares
/// the command log.
/// </summary>
public sealed record SmtpScript
{
    private readonly List<string> _commands = [];
    private int _greetingsSent;

    /// <summary>Gets the greeting; several lines may be separated by CRLF.</summary>
    public string Greeting { get; init; } = "220 mail.test ESMTP";

    /// <summary>
    /// Gets the greeting for the second and later connections (e.g. "421 too busy"); null repeats
    /// <see cref="Greeting"/>.
    /// </summary>
    public string? LaterGreeting { get; init; }

    /// <summary>
    /// Gets the reply to EHLO that replaces the normal one (e.g. a rejection); null answers 250 with
    /// <see cref="Capabilities"/>.
    /// </summary>
    public string? EhloReply { get; init; }

    /// <summary>Gets the extensions listed in the EHLO reply, after the <c>250-mail.test</c> line.</summary>
    public IReadOnlyList<string> Capabilities { get; init; } = ["PIPELINING", "STARTTLS"];

    /// <summary>Gets the reply to STARTTLS; the server upgrades to TLS only when it starts with 220.</summary>
    public string StartTlsReply { get; init; } = "220 Ready to start TLS";

    /// <summary>Gets a value indicating whether the server accepts the connection but never sends a greeting.</summary>
    public bool SilentGreeting { get; init; }

    /// <summary>
    /// Gets a value indicating whether every reply is sent one byte at a time with a short pause, so it arrives in many
    /// pieces.
    /// </summary>
    public bool SplitWritesIntoBytes { get; init; }

    /// <summary>Gets a value indicating whether EHLO is answered with a multi-line reply that never ends.</summary>
    public bool EndlessReply { get; init; }

    /// <summary>Gets a copy of the commands received on all connections, in order.</summary>
    public IReadOnlyList<string> Commands
    {
        get
        {
            lock (_commands)
            {
                return [.. _commands];
            }
        }
    }

    /// <summary>Gets how many greetings were sent (one per connection that got one).</summary>
    public int GreetingsSent => Volatile.Read(ref _greetingsSent);

    /// <summary>Adds a received command to <see cref="Commands"/>.</summary>
    /// <param name="command">The command line, without its line ending.</param>
    internal void Record(string command)
    {
        lock (_commands)
        {
            _commands.Add(command);
        }
    }

    /// <summary>Counts a greeting that is about to be sent.</summary>
    /// <returns>How many greetings have been sent, this one included.</returns>
    internal int CountGreeting() => Interlocked.Increment(ref _greetingsSent);
}

/// <summary>
/// A TCP server on 127.0.0.1 that answers every connection like a plain HTTP server (400 Bad Request), for clients that
/// expect TLS.
/// </summary>
public sealed class PlainTcpServer : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();

    /// <summary>
    /// Initializes a new instance of the <see cref="PlainTcpServer"/> class, listening on a free port.
    /// </summary>
    public PlainTcpServer()
    {
        _listener.Start();
        ServerThread.Start("PlainTcpServer", () =>
        {
            while (!_stop.IsCancellationRequested)
            {
                try
                {
                    using var socket = _listener.AcceptSocket();
                    var buffer = new byte[4096];
                    socket.ReceiveTimeout = 2000;
                    try
                    {
                        socket.Receive(buffer);
                    }
                    catch (SocketException)
                    {
                    }

                    socket.Send("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray());
                    socket.Shutdown(SocketShutdown.Both);
                }
                catch (Exception)
                {
                    return;
                }
            }
        });
    }

    /// <summary>Gets the server's address and port, e.g. <c>127.0.0.1:50123</c>.</summary>
    public string Target => $"127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";

    /// <inheritdoc />
    public void Dispose()
    {
        _stop.Cancel();
        _listener.Stop();
        _stop.Dispose();
    }
}
