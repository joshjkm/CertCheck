using System.Net;
using System.Net.Sockets;

namespace CertCheck.Core.Tests.Infrastructure;

/// <summary>
/// Server that sends some bytes to each connection and then one more every 50 ms without end, so no single read times
/// out but the exchange never finishes.
/// </summary>
public sealed class TricklingServer : IDisposable
{
    /// <summary>The start of a TLS handshake record of 16 KB holding a ServerHello, whose rest trickles in.</summary>
    public static readonly byte[] TlsRecordStart = [0x16, 3, 3, 0x40, 0, 2, 0, 0x3f, 0xfc];

    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly byte[] _start;
    private volatile bool _stopped;

    /// <summary>Starts the server on a free loopback port.</summary>
    /// <param name="start">The bytes to send first.</param>
    public TricklingServer(byte[] start)
    {
        _start = start;
        _listener.Start();
        ServerThread.Start("TricklingServer accept", () =>
        {
            while (true)
            {
                var client = _listener.AcceptTcpClient();
                ServerThread.Start("TricklingServer connection", () => Trickle(client));
            }
        });
    }

    /// <summary>Gets the server's port.</summary>
    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    /// <summary>Gets the server's address as <c>127.0.0.1:port</c>.</summary>
    public string Target => $"127.0.0.1:{Port}";

    /// <summary>Sends the start, then a byte at a time until the client closes or the server stops.</summary>
    private void Trickle(TcpClient client)
    {
        using (client)
        {
            var stream = client.GetStream();
            stream.Write(_start);
            while (!_stopped)
            {
                Thread.Sleep(50);
                stream.WriteByte((byte)'x');
            }
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _stopped = true;
        _listener.Dispose();
    }
}

/// <summary>Server that reads each request, answers with the same bytes and closes the connection.</summary>
public sealed class FixedResponseServer : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);

    /// <summary>Starts the server on a free loopback port.</summary>
    /// <param name="response">The bytes to answer with.</param>
    public FixedResponseServer(byte[] response)
    {
        _listener.Start();
        ServerThread.Start("FixedResponseServer accept", () =>
        {
            while (true)
            {
                using var client = _listener.AcceptTcpClient();
                var stream = client.GetStream();
                _ = stream.Read(new byte[8192]);
                stream.Write(response);
                client.Client.Shutdown(SocketShutdown.Send);

                // Wait for the client to close: closing first with data unread would reset the connection.
                _ = stream.Read(new byte[8192]);
            }
        });
    }

    /// <summary>Gets the server's port.</summary>
    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    /// <inheritdoc />
    public void Dispose() => _listener.Dispose();
}

/// <summary>
/// Proxy that passes its first connection on to another server and leaves every later one unanswered or closes it, like
/// a server that limits connections.
/// </summary>
public sealed class FirstConnectionOnlyProxy : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    /// <summary>The open connections, closed on dispose; guarded by a lock on the list.</summary>
    private readonly List<TcpClient> _clients = [];

    /// <summary>Starts the proxy on a free loopback port.</summary>
    /// <param name="port">The loopback port of the server that gets the first connection.</param>
    /// <param name="closeOthers">Whether to close later connections instead of leaving them unanswered.</param>
    public FirstConnectionOnlyProxy(int port, bool closeOthers)
    {
        _listener.Start();
        ServerThread.Start("FirstConnectionOnlyProxy accept", () =>
        {
            var client = Keep(_listener.AcceptTcpClient());
            var server = Keep(new TcpClient());
            server.Connect(IPAddress.Loopback, port);
            ServerThread.Start("FirstConnectionOnlyProxy up", () => client.GetStream().CopyTo(server.GetStream()));
            ServerThread.Start("FirstConnectionOnlyProxy down", () => server.GetStream().CopyTo(client.GetStream()));
            while (true)
            {
                var other = Keep(_listener.AcceptTcpClient());
                if (closeOthers)
                {
                    // Read the ClientHello first, so the client sees the connection close during the handshake.
                    ServerThread.Start("FirstConnectionOnlyProxy close", () =>
                    {
                        other.GetStream().ReadExactly(new byte[5]);
                        other.Close();
                    });
                }
            }
        });
    }

    /// <summary>Gets the proxy's address as <c>127.0.0.1:port</c>.</summary>
    public string Target => $"127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";

    private TcpClient Keep(TcpClient client)
    {
        lock (_clients)
        {
            _clients.Add(client);
        }

        return client;
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _listener.Dispose();
        lock (_clients)
        {
            _clients.ForEach(c => c.Dispose());
        }
    }
}
