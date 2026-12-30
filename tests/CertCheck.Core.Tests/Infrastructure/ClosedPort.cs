using System.Net;
using System.Net.Sockets;

namespace CertCheck.Core.Tests.Infrastructure;

/// <summary>
/// Gives tests TCP ports that refuse connections. Each port stays bound, without listening, until the test run ends.
/// A port that is given up instead can be picked by another test's server, and Windows keeps trying a refused
/// connection for about two seconds, so the test would then reach that server.
/// </summary>
public static class ClosedPort
{
    /// <summary>The sockets that hold the ports; guarded by a lock on the list.</summary>
    private static readonly List<Socket> Held = [];

    /// <summary>Returns a port that nothing listens on, on any IPv4 address of this computer.</summary>
    /// <returns>The port.</returns>
    public static int Next()
    {
        // On Windows, only an exclusive socket on every address keeps others from listening on one address.
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { ExclusiveAddressUse = true };
        socket.Bind(new IPEndPoint(IPAddress.Any, 0));
        lock (Held)
        {
            Held.Add(socket);
        }

        return ((IPEndPoint)socket.LocalEndPoint!).Port;
    }

    /// <summary>Returns a loopback target whose port nothing listens on (see <see cref="Next"/>).</summary>
    /// <returns>The target as <c>127.0.0.1:port</c>.</returns>
    public static string Target() => $"127.0.0.1:{Next()}";
}
