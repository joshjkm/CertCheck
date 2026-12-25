using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using DnsClient;
using DnsClient.Protocol;

namespace CertCheck.Core.Dns;

/// <summary>
/// An <see cref="IDnsResolver"/> built on the DnsClient library, which sends its own UDP and TCP DNS queries (falling
/// back to TCP for truncated answers). The operating system's resolver and cache are never used: with no server given,
/// the DNS servers configured on this computer are queried directly, and nothing is cached between queries.
/// </summary>
public sealed class DnsClientResolver : IDnsResolver
{
    private readonly LookupClient _client;
    private readonly DnsResolverOptions _options;

    /// <summary>
    /// Initializes a new instance of the <see cref="DnsClientResolver"/> class for the given servers.
    /// </summary>
    /// <param name="servers">The servers to query, in order.</param>
    /// <param name="options">The query settings; <see cref="DnsResolverOptions.Server"/> is ignored.</param>
    /// <param name="description">The text for <see cref="ServerDescription"/>.</param>
    /// <param name="isSystem">
    /// Whether the servers are this computer's configured DNS servers; if so, a server that answers with an error (e.g.
    /// SERVFAIL or REFUSED, but not NXDOMAIN) is skipped in favor of the next one, as the operating system would.
    /// </param>
    /// <exception cref="DnsInputException"><paramref name="servers"/> is empty.</exception>
    public DnsClientResolver(IReadOnlyList<IPEndPoint> servers, DnsResolverOptions options, string description, bool isSystem)
    {
        if (servers.Count == 0)
        {
            throw new DnsInputException("No DNS server to query.");
        }

        _options = options;
        Servers = servers;
        ServerDescription = description;
        IsSystem = isSystem;
        _client = new LookupClient(new LookupClientOptions(servers.Select(s => new NameServer(s)).ToArray())
        {
            UseCache = false,
            Timeout = options.Timeout,
            Retries = Math.Max(0, options.Retries),
            ThrowDnsErrors = false,
            UseTcpFallback = true,
            UseTcpOnly = options.UseTcpOnly,
            Recursion = options.Recursion,
            RequestDnsSecRecords = options.RequestDnsSec,

            // QueryAsync decides when to ask the next server: DnsClient would also move on after NXDOMAIN.
            ContinueOnDnsError = false,
            ContinueOnEmptyResponse = false,
            UseRandomNameServer = false,
            EnableAuditTrail = false,
        });
    }

    /// <summary>Gets the servers queried, in order.</summary>
    public IReadOnlyList<IPEndPoint> Servers { get; }

    /// <summary>Gets a value indicating whether the servers are this computer's configured DNS servers.</summary>
    public bool IsSystem { get; }

    /// <inheritdoc />
    public string ServerDescription { get; }

    /// <summary>
    /// Creates a resolver for <see cref="DnsResolverOptions.Server"/>: the system resolver when it is empty, otherwise
    /// the given server. A server given by name is first resolved through this computer's DNS servers.
    /// </summary>
    /// <param name="options">The query settings, including the server to query.</param>
    /// <param name="cancellationToken">Cancels resolving a server given by name.</param>
    /// <returns>The resolver.</returns>
    /// <exception cref="DnsInputException">
    /// The server is invalid, can't be resolved, or no DNS server is configured.
    /// </exception>
    public static async Task<IDnsResolver> CreateAsync(DnsResolverOptions options, CancellationToken cancellationToken = default)
    {
        var server = DnsServerAddress.Parse(options.Server);
        if (server.IsSystem)
        {
            var system = SystemServers();
            if (system.Count == 0)
            {
                throw new DnsInputException("No DNS servers are configured on this computer. Enter a DNS server to query, e.g. 8.8.8.8.");
            }

            return new DnsClientResolver(system, options, DescribeSystem(system), isSystem: true);
        }

        if (server.EndPoint is { } endPoint)
        {
            return new DnsClientResolver([endPoint], options, DnsNames.FormatShort(endPoint), isSystem: false);
        }

        // A server given by name: find its addresses through this computer's DNS servers, still with CertCheck's own
        // queries.
        var bootstrap = await CreateAsync(options with { Server = null, UseTcpOnly = false, Recursion = true, RequestDnsSec = false }, cancellationToken)
            .ConfigureAwait(false);
        var addresses = await bootstrap.ResolveAddressesAsync(server.HostName!, cancellationToken).ConfigureAwait(false);
        if (addresses.Addresses.Count == 0)
        {
            throw new DnsInputException($"The DNS server name '{server.HostName}' could not be resolved: {addresses.FailureText}.");
        }

        var endPoints = addresses.Addresses.Select(a => new IPEndPoint(a, server.Port)).ToList();
        var shown = string.Join(", ", endPoints.Select(DnsNames.FormatShort));
        return new DnsClientResolver(endPoints, options, $"{server.Text} ({shown})", isSystem: false);
    }

    /// <summary>
    /// Reads the DNS servers configured on this computer (network adapters on Windows, <c>/etc/resolv.conf</c>
    /// elsewhere).
    /// </summary>
    /// <returns>
    /// The servers without duplicates or IPv6 site-local addresses; empty when none are configured or the configuration
    /// can't be read.
    /// </returns>
    public static IReadOnlyList<IPEndPoint> SystemServers()
    {
        try
        {
            return NameServer.ResolveNameServers(skipIPv6SiteLocal: true, fallbackToGooglePublicDns: false)
                .Select(n => IPAddress.TryParse(n.Address, out var address) ? new IPEndPoint(address, n.Port) : null)
                .OfType<IPEndPoint>()
                .Distinct()
                .ToList();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return [];
        }
    }

    /// <summary>
    /// Describes the system resolver for display, e.g. "System resolver (10.0.0.1, 10.0.0.2)"; at most three servers
    /// are listed.
    /// </summary>
    /// <param name="servers">The servers to describe; null reads them with <see cref="SystemServers"/>.</param>
    /// <returns>The description.</returns>
    public static string DescribeSystem(IReadOnlyList<IPEndPoint>? servers = null)
    {
        servers ??= SystemServers();
        return servers.Count == 0
            ? "System resolver (none configured)"
            : $"System resolver ({string.Join(", ", servers.Take(3).Select(DnsNames.FormatShort))}{(servers.Count > 3 ? ", …" : string.Empty)})";
    }

    /// <summary>
    /// Queries one name on <see cref="Servers"/>, asking the next one when a server doesn't answer. With this computer's
    /// servers (<see cref="IsSystem"/>), the next one is also asked after an error response, except NXDOMAIN, which is an
    /// answer: the name doesn't exist. DNS and network failures are reported in the response, not thrown.
    /// </summary>
    /// <param name="name">The name to query.</param>
    /// <param name="type">The record type to query.</param>
    /// <param name="cancellationToken">Cancels the query.</param>
    /// <returns>
    /// The response, else the first error response, or a timeout or network error response when no server answered.
    /// </returns>
    /// <exception cref="DnsInputException"><paramref name="name"/> is not a valid DNS name.</exception>
    /// <exception cref="OperationCanceledException">The query was cancelled.</exception>
    public async Task<DnsResponse> QueryAsync(string name, DnsRecordType type, CancellationToken cancellationToken = default)
    {
        var stopwatch = Stopwatch.StartNew();
        DnsResponse? error = null;
        DnsResponse? failure = null;
        foreach (var server in Servers)
        {
            var response = await QueryServerAsync(server, name, type, stopwatch, cancellationToken).ConfigureAwait(false);
            if (!response.Responded)
            {
                failure = response;
            }
            else if (!IsSystem || response.Status is DnsResponseStatus.NoError or DnsResponseStatus.NameError)
            {
                return response;
            }
            else
            {
                error ??= response;
            }
        }

        return error ?? failure!;
    }

    /// <summary>
    /// Queries one name on one server. A failure's text names every server, since it is only reported when none answered.
    /// </summary>
    private async Task<DnsResponse> QueryServerAsync(IPEndPoint server, string name, DnsRecordType type, Stopwatch stopwatch, CancellationToken cancellationToken)
    {
        var tried = string.Join(", ", Servers.Select(DnsNames.Format));
        try
        {
            var response = await _client.QueryServerAsync([new NameServer(server)], name, (QueryType)(int)type, QueryClass.IN, cancellationToken).ConfigureAwait(false);
            var header = response.Header;
            var (status, text) = MapResponseCode(header.ResponseCode);
            return new DnsResponse
            {
                QueryName = name,
                QueryType = type,
                Server = response.NameServer?.ToString() ?? tried,
                Status = status,
                StatusText = text,
                Authoritative = header.HasAuthorityAnswer,
                RecursionAvailable = header.RecursionAvailable,
                RecursionDesired = header.RecursionDesired,
                Truncated = header.ResultTruncated,
                AuthenticData = header.IsAuthenticData,
                Answers = response.Answers.Select(Map).ToList(),
                Authority = response.Authorities.Select(Map).ToList(),
                Additional = response.Additionals.Where(r => r.RecordType != ResourceRecordType.OPT).Select(Map).ToList(),
                Elapsed = stopwatch.Elapsed,
                MessageSize = response.MessageSize,
            };
        }
        catch (DnsResponseException ex) when (!cancellationToken.IsCancellationRequested)
        {
            var timeout = ex.Code == DnsResponseCode.ConnectionTimeout;
            var seconds = _options.Timeout.TotalSeconds.ToString("0.#", CultureInfo.InvariantCulture);
            return Failed(name, type, tried, stopwatch.Elapsed,
                timeout ? DnsResponseStatus.Timeout : DnsResponseStatus.NetworkError,
                timeout ? $"No response from {tried} within {seconds} s" : $"Query to {tried} failed: {ex.DnsError ?? ex.Message}");
        }
        catch (DnsResponseParseException) when (!cancellationToken.IsCancellationRequested)
        {
            // The exception's own message is a dump of the response.
            return Failed(name, type, tried, stopwatch.Elapsed, DnsResponseStatus.NetworkError,
                $"The response from {DnsNames.Format(server)} is malformed: a record is damaged or cut short");
        }
        catch (Exception ex) when (ex is SocketException or IOException or ObjectDisposedException && !cancellationToken.IsCancellationRequested)
        {
            return Failed(name, type, tried, stopwatch.Elapsed, DnsResponseStatus.NetworkError, $"Query to {tried} failed: {ex.Message}");
        }
        catch (ArgumentException ex)
        {
            throw new DnsInputException($"'{name}' is not a valid DNS name: {ex.Message}", ex);
        }
        catch (Exception ex) when (cancellationToken.IsCancellationRequested && ex is not OperationCanceledException)
        {
            // DnsClient reports a cancelled query as a DnsResponseException ("Query 1234 => name IN A …"). Rethrow it
            // as the cancellation it is, so the caller reports it as cancelled rather than failed.
            throw new OperationCanceledException("The DNS query was cancelled.", ex, cancellationToken);
        }
    }

    /// <summary>Builds the response for a query that got no answer (a timeout or a network error).</summary>
    private static DnsResponse Failed(string name, DnsRecordType type, string server, TimeSpan elapsed, DnsResponseStatus status, string error) => new()
    {
        QueryName = name,
        QueryType = type,
        Server = server,
        Status = status,
        StatusText = status == DnsResponseStatus.Timeout ? "timed out" : "network error",
        Error = error,
        Elapsed = elapsed,
    };

    /// <summary>Maps a DNS response code to a status and its standard mnemonic, e.g. NXDOMAIN.</summary>
    private static (DnsResponseStatus Status, string Text) MapResponseCode(DnsHeaderResponseCode code) => code switch
    {
        DnsHeaderResponseCode.NoError => (DnsResponseStatus.NoError, "NOERROR"),
        DnsHeaderResponseCode.NotExistentDomain => (DnsResponseStatus.NameError, "NXDOMAIN"),
        DnsHeaderResponseCode.ServerFailure => (DnsResponseStatus.ServerFailure, "SERVFAIL"),
        DnsHeaderResponseCode.Refused => (DnsResponseStatus.Refused, "REFUSED"),
        DnsHeaderResponseCode.FormatError => (DnsResponseStatus.FormatError, "FORMERR"),
        DnsHeaderResponseCode.NotImplemented => (DnsResponseStatus.NotImplemented, "NOTIMP"),
        _ => (DnsResponseStatus.OtherError, $"RCODE {((int)code).ToString(CultureInfo.InvariantCulture)}"),
    };

    /// <summary>Converts a DnsClient record to a <see cref="DnsRecord"/>, filling in the fields for its type.</summary>
    private static DnsRecord Map(DnsResourceRecord record)
    {
        var data = PresentationData(record);
        var result = new DnsRecord(DnsNames.Trim(record.DomainName.Value), (DnsRecordType)(int)record.RecordType, record.TimeToLive, data);
        return record switch
        {
            ARecord a => result with { Address = a.Address },
            AaaaRecord aaaa => result with { Address = aaaa.Address },
            CNameRecord cname => result with { Target = DnsNames.Trim(cname.CanonicalName.Value) },
            MxRecord mx => result with { Target = DnsNames.Trim(mx.Exchange.Value), Preference = mx.Preference },
            NsRecord ns => result with { Target = DnsNames.Trim(ns.NSDName.Value) },
            PtrRecord ptr => result with { Target = DnsNames.Trim(ptr.PtrDomainName.Value) },
            SrvRecord srv => result with { Target = DnsNames.Trim(srv.Target.Value), Preference = srv.Priority },
            TxtRecord txt => result with { Text = string.Concat(txt.Text), TextStrings = txt.Text.ToList() },
            CaaRecord caa => result with { Caa = new CaaProperty(caa.Flags, caa.Tag, caa.Value) },
            _ => result,
        };
    }

    /// <summary>Returns the record data in zone-file format (what dig shows after the type).</summary>
    private static string PresentationData(DnsResourceRecord record)
    {
        static string Quote(string text) => "\"" + text.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal) + "\"";
        var c = CultureInfo.InvariantCulture;
        switch (record)
        {
            case ARecord a:
                return a.Address.ToString();
            case AaaaRecord aaaa:
                return aaaa.Address.ToString();
            case CNameRecord cname:
                return cname.CanonicalName.Value;
            case NsRecord ns:
                return ns.NSDName.Value;
            case PtrRecord ptr:
                return ptr.PtrDomainName.Value;
            case MxRecord mx:
                return string.Create(c, $"{mx.Preference} {mx.Exchange.Value}");
            case TxtRecord txt:
                return string.Join(' ', txt.Text.Select(Quote));
            case SoaRecord soa:
                return string.Create(c, $"{soa.MName.Value} {soa.RName.Value} {soa.Serial} {soa.Refresh} {soa.Retry} {soa.Expire} {soa.Minimum}");
            case SrvRecord srv:
                return string.Create(c, $"{srv.Priority} {srv.Weight} {srv.Port} {srv.Target.Value}");
            case CaaRecord caa:
                return string.Create(c, $"{caa.Flags} {caa.Tag} {Quote(caa.Value)}");
        }

        // For other types, take the data from DnsClient's own formatting, "<name> <ttl> <class> <type> <data>".
        var parts = record.ToString().Split((char[]?)null, 5, StringSplitOptions.RemoveEmptyEntries);
        return parts.Length == 5 ? parts[4] : string.Empty;
    }
}

/// <summary>Addresses found for a host name, with the responses that produced them.</summary>
/// <param name="Host">The host name that was resolved.</param>
/// <param name="Addresses">The addresses found, IPv4 before IPv6, without duplicates.</param>
/// <param name="A">The response to the A query.</param>
/// <param name="Aaaa">The response to the AAAA query.</param>
public sealed record DnsAddressResult(string Host, IReadOnlyList<IPAddress> Addresses, DnsResponse A, DnsResponse Aaaa)
{
    /// <summary>
    /// Gets the CNAME chain that led to the addresses (from the A query, or the AAAA query when the A query had none).
    /// </summary>
    public IReadOnlyList<DnsRecord> AliasChain => A.AliasChain.Count > 0 ? A.AliasChain : Aaaa.AliasChain;

    /// <summary>
    /// Gets why no address was found, e.g. "NXDOMAIN (name does not exist) from 8.8.8.8:53". A query that got no
    /// response is reported first, then a failed A query, then the AAAA query.
    /// </summary>
    public string FailureText
    {
        get
        {
            var worst = !A.Responded ? A : !Aaaa.Responded ? Aaaa : A.Status != DnsResponseStatus.NoError ? A : Aaaa;
            return worst.Status == DnsResponseStatus.NoError
                ? $"no A or AAAA records (from {worst.Server})"
                : worst.Responded ? $"{worst.Describe()} from {worst.Server}" : worst.Describe();
        }
    }
}

/// <summary>Extension methods for <see cref="IDnsResolver"/> and <see cref="DnsResponse"/>.</summary>
public static class DnsResolverExtensions
{
    /// <summary>
    /// Resolves a host name to its IPv4 and IPv6 addresses (IPv4 first), following CNAMEs; the A and AAAA queries are
    /// sent at the same time.
    /// </summary>
    /// <param name="resolver">The resolver to query.</param>
    /// <param name="host">The host name to resolve.</param>
    /// <param name="cancellationToken">Cancels the queries.</param>
    /// <returns>The addresses found, with both responses.</returns>
    public static async Task<DnsAddressResult> ResolveAddressesAsync(this IDnsResolver resolver, string host, CancellationToken cancellationToken = default)
    {
        var a = resolver.QueryAsync(host, DnsRecordType.A, cancellationToken);
        var aaaa = resolver.QueryAsync(host, DnsRecordType.AAAA, cancellationToken);
        await Task.WhenAll(a, aaaa).ConfigureAwait(false);
        var addresses = a.Result.AnswersOf(DnsRecordType.A).Concat(aaaa.Result.AnswersOf(DnsRecordType.AAAA))
            .Select(r => r.Address).OfType<IPAddress>().Distinct().ToList();
        return new DnsAddressResult(host, addresses, a.Result, aaaa.Result);
    }

    /// <summary>Returns the TXT records in a response's answers, in the order received.</summary>
    /// <param name="response">The response to a TXT query.</param>
    /// <returns>One string per TXT record, its character strings joined without separators.</returns>
    public static IReadOnlyList<string> TxtStrings(this DnsResponse response) =>
        response.AnswersOf(DnsRecordType.TXT).Select(r => r.Text ?? string.Empty).ToList();
}
