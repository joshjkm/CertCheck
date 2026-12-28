using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using DnsClient;

namespace CertCheck.Core.Dns;

/// <summary>Thrown when a host name could not be resolved for a connection.</summary>
/// <param name="host">The host name.</param>
/// <param name="reason">The reason, e.g. "NXDOMAIN (name does not exist) from 10.0.0.1:53".</param>
public sealed class HostResolutionException(string host, string reason) : Exception($"Could not resolve {host}: {reason}")
{
    /// <summary>Gets the host name that could not be resolved.</summary>
    public string Host { get; } = host;

    /// <summary>Gets why the host name could not be resolved.</summary>
    public string Reason { get; } = reason;
}

/// <summary>
/// Resolves host names for outgoing connections with CertCheck's DNS client, keeping the parts of the operating
/// system's behavior people rely on: IP addresses are used as they are, "localhost" is the loopback address (RFC 6761),
/// and a name without dots (e.g. "intranet") is tried with this computer's DNS search suffixes first. The hosts file is
/// not read.
/// </summary>
public static class HostResolution
{
    /// <summary>The resolver configuration file of Linux and macOS.</summary>
    private const string ResolvConf = "/etc/resolv.conf";

    /// <summary>
    /// Resolves a host name to the addresses to connect to, IPv4 first (more commonly reachable), then IPv6.
    /// </summary>
    /// <param name="resolver">The resolver to query.</param>
    /// <param name="host">The host name or IP address; brackets around an IPv6 address are allowed.</param>
    /// <param name="cancellationToken">Cancels the queries.</param>
    /// <param name="searchSuffixes">
    /// Suffixes for names without dots; null uses <see cref="SystemSearchSuffixes"/>.
    /// </param>
    /// <returns>The addresses, never empty.</returns>
    /// <exception cref="HostResolutionException">The name is invalid or has no address.</exception>
    public static async Task<IReadOnlyList<IPAddress>> ResolveHostAsync(this IDnsResolver resolver, string host, CancellationToken cancellationToken = default,
        IReadOnlyList<string>? searchSuffixes = null)
    {
        var name = (host ?? string.Empty).Trim().Trim('[', ']');
        if (DnsServerAddress.TryParseAddress(name, out var literal))
        {
            return [literal];
        }

        name = name.TrimEnd('.');
        if (name.Equals("localhost", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
        {
            return [IPAddress.Loopback, IPAddress.IPv6Loopback];
        }

        string normalized;
        try
        {
            normalized = DnsNames.Normalize(name);
        }
        catch (DnsInputException ex)
        {
            throw new HostResolutionException(host ?? string.Empty, ex.Message.TrimEnd('.'));
        }

        var candidates = new List<string>();
        if (!normalized.Contains('.'))
        {
            candidates.AddRange((searchSuffixes ?? SystemSearchSuffixes()).Select(s => $"{normalized}.{s}"));
        }

        // The name as typed is always tried, and last, so when every attempt fails, its failure is the one reported.
        candidates.Add(normalized);
        DnsAddressResult? result = null;
        foreach (var candidate in candidates.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            result = await resolver.ResolveAddressesAsync(candidate, cancellationToken).ConfigureAwait(false);
            if (result.Addresses.Count > 0)
            {
                return result.Addresses.OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1).ToList();
            }
        }

        throw new HostResolutionException(normalized, result!.FailureText);
    }

    /// <summary>
    /// Reads the DNS search suffixes configured on this computer: each network connection's DNS suffix (or the search
    /// list in <c>/etc/resolv.conf</c>), then the computer's primary DNS domain.
    /// </summary>
    /// <returns>
    /// The suffixes, lower-case and without duplicates; empty when none are configured or the settings can't be read.
    /// </returns>
    public static IReadOnlyList<string> SystemSearchSuffixes() => SystemSearchSuffixes(OperatingSystem.IsWindows() ? null : ResolvConf);

    /// <summary>
    /// Reads the search suffixes from the network connections, or from a <c>resolv.conf</c> file when
    /// <paramref name="resolvConf"/> isn't null, then adds the computer's primary DNS domain.
    /// </summary>
    internal static IReadOnlyList<string> SystemSearchSuffixes(string? resolvConf)
    {
        var suffixes = new List<string>();
        try
        {
            // DnsClient keeps only one suffix per server, so it would lose all but one name of a search list.
            suffixes.AddRange(resolvConf is not null ? ResolvConfSuffixes(File.ReadAllText(resolvConf)) : NameServer.ResolveNameServers(skipIPv6SiteLocal: true, fallbackToGooglePublicDns: false)
                .Select(n => n.DnsSuffix).OfType<string>());
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // The network settings can't be read: continue without connection suffixes.
        }

        try
        {
            suffixes.Add(IPGlobalProperties.GetIPGlobalProperties().DomainName);
        }
        catch (Exception ex) when (ex is NetworkInformationException or PlatformNotSupportedException)
        {
        }

        return suffixes
            .Select(s => s.Trim().Trim('.').ToLowerInvariant())
            .Where(s => s.Length > 0 && s.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_'))
            .Distinct()
            .ToList();
    }

    /// <summary>
    /// Returns the search list of a <c>resolv.conf</c> file: the names of its last <c>search</c> line, or the name of its
    /// last <c>domain</c> line, whichever comes last (resolv.conf(5)).
    /// </summary>
    private static string[] ResolvConfSuffixes(string text)
    {
        string[] suffixes = [];
        foreach (var line in text.Split('\n'))
        {
            var words = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (words is ["search" or "domain", _, ..])
            {
                suffixes = words[0] == "search" ? words[1..] : [words[1]];
            }
        }

        return suffixes;
    }

    /// <summary>
    /// Connects a TCP socket to <paramref name="host"/>, resolved with <paramref name="resolver"/>, trying each address
    /// in turn. Every address but the last gets <paramref name="perAddressTimeout"/> before the next one is tried.
    /// </summary>
    /// <param name="resolver">The resolver to query.</param>
    /// <param name="host">The host name or IP address.</param>
    /// <param name="port">The TCP port.</param>
    /// <param name="perAddressTimeout">How long each address but the last may take to accept the connection.</param>
    /// <param name="cancellationToken">Cancels resolving and connecting.</param>
    /// <returns>The connected socket, which the caller owns.</returns>
    /// <exception cref="HostResolutionException">The host name could not be resolved.</exception>
    /// <exception cref="SocketException">No address accepted the connection.</exception>
    public static async Task<Socket> ConnectAsync(this IDnsResolver resolver, string host, int port, TimeSpan perAddressTimeout, CancellationToken cancellationToken)
    {
        var addresses = await resolver.ResolveHostAsync(host, cancellationToken).ConfigureAwait(false);
        return await ConnectAsync(addresses, host, port, perAddressTimeout, family => new Socket(family, SocketType.Stream, ProtocolType.Tcp), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Connects to the first of the addresses that accepts the connection, with sockets from
    /// <paramref name="createSocket"/>. An address whose family this computer doesn't support (e.g. IPv6 turned off) counts
    /// as one that doesn't.
    /// </summary>
    internal static async Task<Socket> ConnectAsync(IReadOnlyList<IPAddress> addresses, string host, int port, TimeSpan perAddressTimeout,
        Func<AddressFamily, Socket> createSocket, CancellationToken cancellationToken)
    {
        Exception? last = null;
        for (var i = 0; i < addresses.Count; i++)
        {
            Socket? socket = null;
            try
            {
                socket = createSocket(addresses[i].AddressFamily);
                socket.NoDelay = true;
                using var attempt = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                if (i < addresses.Count - 1)
                {
                    attempt.CancelAfter(perAddressTimeout);
                }

                await socket.ConnectAsync(new IPEndPoint(addresses[i], port), attempt.Token).ConfigureAwait(false);
                return socket;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                socket?.Dispose();
                last = new SocketException((int)SocketError.TimedOut, $"Connection to {addresses[i]}:{port} timed out.");
            }
            catch (SocketException ex)
            {
                socket?.Dispose();
                last = ex;
            }
            catch
            {
                socket?.Dispose();
                throw;
            }
        }

        throw last is SocketException socketError && addresses.Count == 1
            ? socketError
            : new SocketException((int)((last as SocketException)?.SocketErrorCode ?? SocketError.HostUnreachable),
                $"Could not connect to {host} on port {port} ({string.Join(", ", addresses)}): {last?.Message}");
    }
}

/// <summary>
/// <see cref="HttpClient"/> handlers whose connections resolve host names with CertCheck's DNS client instead of the
/// operating system's resolver. With a proxy, only the proxy's own name is resolved here; the proxy resolves the
/// target.
/// </summary>
public static class DnsHttpHandler
{
    /// <summary>
    /// How long one address may take to accept a connection before the next address of the host is tried.
    /// </summary>
    public static readonly TimeSpan PerAddressTimeout = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Creates a handler that resolves names with <paramref name="resolver"/>. It uses the system proxy and answers its
    /// authentication challenges (Negotiate or NTLM) with the signed-in user's credentials, which most corporate
    /// networks require for outbound requests, and accepts compressed responses.
    /// </summary>
    /// <param name="resolver">The resolver to use; null uses <see cref="SystemDnsResolver.Shared"/>.</param>
    /// <returns>The new handler.</returns>
    public static SocketsHttpHandler Create(IDnsResolver? resolver = null) => Configure(new SocketsHttpHandler
    {
        DefaultProxyCredentials = CredentialCache.DefaultCredentials,
        AutomaticDecompression = DecompressionMethods.All,
    }, resolver);

    /// <summary>
    /// Makes <paramref name="handler"/> connect through <see cref="HostResolution.ConnectAsync"/>, so host names are
    /// resolved with <paramref name="resolver"/>.
    /// </summary>
    /// <param name="handler">The handler to configure.</param>
    /// <param name="resolver">The resolver to use; null uses <see cref="SystemDnsResolver.Shared"/>.</param>
    /// <returns><paramref name="handler"/>, for chaining.</returns>
    public static SocketsHttpHandler Configure(SocketsHttpHandler handler, IDnsResolver? resolver = null)
    {
        var dns = resolver ?? SystemDnsResolver.Shared;
        handler.ConnectCallback = async (context, cancellationToken) =>
        {
            var socket = await dns.ConnectAsync(context.DnsEndPoint.Host, context.DnsEndPoint.Port, PerAddressTimeout, cancellationToken).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        };
        return handler;
    }
}
