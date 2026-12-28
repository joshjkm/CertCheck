using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using CertCheck.Core.Analysis;

namespace CertCheck.Core.Dns.Dnssec;

/// <summary>The root servers (IANA named.root, 2026): where the walk down from the root starts.</summary>
public static class RootHints
{
    /// <summary>Gets the IPv4 and IPv6 addresses of the 13 root servers.</summary>
    public static IReadOnlyList<IPAddress> Addresses { get; } =
    [
        IPAddress.Parse("198.41.0.4"), IPAddress.Parse("170.247.170.2"), IPAddress.Parse("192.33.4.12"), IPAddress.Parse("199.7.91.13"),
        IPAddress.Parse("192.203.230.10"), IPAddress.Parse("192.5.5.241"), IPAddress.Parse("192.112.36.4"), IPAddress.Parse("198.97.190.53"),
        IPAddress.Parse("192.36.148.17"), IPAddress.Parse("192.58.128.30"), IPAddress.Parse("193.0.14.129"), IPAddress.Parse("199.7.83.42"),
        IPAddress.Parse("202.12.27.33"),
        IPAddress.Parse("2001:503:ba3e::2:30"), IPAddress.Parse("2801:1b8:10::b"), IPAddress.Parse("2001:500:2::c"), IPAddress.Parse("2001:500:2d::d"),
        IPAddress.Parse("2001:500:a8::e"), IPAddress.Parse("2001:500:2f::f"), IPAddress.Parse("2001:500:12::d0d"), IPAddress.Parse("2001:500:1::53"),
        IPAddress.Parse("2001:7fe::53"), IPAddress.Parse("2001:503:c27::2:30"), IPAddress.Parse("2001:7fd::1"), IPAddress.Parse("2001:500:9f::42"),
        IPAddress.Parse("2001:dc3::35"),
    ];
}

/// <summary>
/// A resolver (the DNS server chosen on the page, or this computer's), asked with RD, DO and CD: CD makes a validating
/// resolver return the data even when it fails validation, so CertCheck can say why.
/// </summary>
/// <param name="client">Sends the queries.</param>
/// <param name="servers">The resolver's addresses, asked in order.</param>
/// <param name="description">The description of the resolver for reports.</param>
public sealed class ResolverSource(DnsWireClient client, IReadOnlyList<IPEndPoint> servers, string description) : IDnssecSource
{
    /// <inheritdoc />
    public string Description { get; } = description;

    /// <summary>Gets the resolver's addresses, asked in order.</summary>
    public IReadOnlyList<IPEndPoint> Servers { get; } = servers;

    /// <summary>
    /// Creates a source for the server in <paramref name="options"/>, or for this computer's DNS servers when it is
    /// empty.
    /// </summary>
    /// <param name="options">The server to ask and the timeout.</param>
    /// <param name="cancellationToken">Cancels resolving the server's name.</param>
    /// <returns>The source.</returns>
    /// <exception cref="DnsInputException">The server is invalid, can't be resolved, or none is configured.</exception>
    public static async Task<ResolverSource> CreateAsync(DnsResolverOptions options, CancellationToken cancellationToken = default)
    {
        var client = new DnsWireClient(options.Timeout);
        var server = DnsServerAddress.Parse(options.Server);
        if (server.IsSystem)
        {
            var system = DnsClientResolver.SystemServers();
            return system.Count == 0
                ? throw new DnsInputException("No DNS servers are configured on this computer. Enter a DNS server to query, e.g. 8.8.8.8.")
                : new ResolverSource(client, system, DnsClientResolver.DescribeSystem(system));
        }

        if (server.EndPoint is { } endPoint)
        {
            return new ResolverSource(client, [endPoint], DnsNames.FormatShort(endPoint));
        }

        var resolver = await DnsClientResolver.CreateAsync(options, cancellationToken).ConfigureAwait(false);
        return new ResolverSource(client, ((DnsClientResolver)resolver).Servers, resolver.ServerDescription);
    }

    /// <summary>
    /// Gets how long to wait before asking once more when a query got no usable answer because a server didn't answer
    /// it over UDP, though that server has answered before.
    /// </summary>
    /// <remarks>
    /// Lost packets come in bursts, and one unanswered query makes a whole validation inconclusive. Only those servers
    /// are asked again, with one try each, and only when the check has time left for it. A server that never answered
    /// isn't asked again (unless <see cref="AssumeAnswering"/> is set), so a blocked or wrong server is reported
    /// without delay.
    /// </remarks>
    public TimeSpan RetryDelay { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>
    /// Gets or sets a value indicating whether to also ask again a server that hasn't answered yet, until it leaves a
    /// query unanswered twice.
    /// </summary>
    /// <remarks>
    /// For the pages whose other lookups go to the same server (Email, Scan Website), where an unanswered first query
    /// is far more likely a lost packet than a blocked server. Off for the DNSSEC page, which falls back to the zones'
    /// own servers without waiting.
    /// </remarks>
    public bool AssumeAnswering { get; set; }

    /// <summary>The client for the second round: one UDP try per server.</summary>
    private readonly DnsWireClient _again = new(client.Timeout, udpAttempts: 1);

    /// <summary>
    /// Servers that have sent a response (any response code): they are reachable, so their silence is a lost packet.
    /// </summary>
    private readonly ConcurrentDictionary<IPEndPoint, byte> _heard = new();

    /// <summary>Servers that have never answered, and didn't answer when asked again either.</summary>
    private readonly ConcurrentDictionary<IPEndPoint, byte> _silent = new();

    /// <inheritdoc />
    public Task<WireResponse> QueryAsync(DnsName name, int type, CancellationToken cancellationToken) =>
        QueryAsync(name, type, TimeSpan.MaxValue, cancellationToken);

    /// <summary>
    /// Asks the servers in order until one gives a usable answer. When none does because servers didn't answer, asks
    /// those that are known to answer (see <see cref="RetryDelay"/>) once more, if <paramref name="timeLeft"/> allows
    /// it.
    /// </summary>
    /// <param name="name">The name to ask about.</param>
    /// <param name="type">The record type to ask for.</param>
    /// <param name="timeLeft">How long the check may still take.</param>
    /// <param name="cancellationToken">Cancels the query.</param>
    /// <returns>
    /// The first usable answer; otherwise the first SERVFAIL or REFUSED, or the response of a server that didn't
    /// answer.
    /// </returns>
    public async Task<WireResponse> QueryAsync(DnsName name, int type, TimeSpan timeLeft, CancellationToken cancellationToken)
    {
        var started = Stopwatch.GetTimestamp();
        var query = new WireQuery(name, type, Recursion: true, CheckingDisabled: true);
        var first = await AskAsync(Servers, client, query, cancellationToken).ConfigureAwait(false);
        if (first.Answer is { } answer)
        {
            return answer;
        }

        var again = first.TimedOut.Where(s => _heard.ContainsKey(s) || (AssumeAnswering && !_silent.ContainsKey(s))).ToList();

        // A second round takes up to one timeout per server, two when a truncated answer has to be fetched over TCP.
        if (again.Count == 0 || timeLeft - Stopwatch.GetElapsedTime(started) < RetryDelay + _again.Timeout * (2 * again.Count))
        {
            return first.Best;
        }

        await Task.Delay(RetryDelay, cancellationToken).ConfigureAwait(false);
        var second = await AskAsync(again, _again, query, cancellationToken).ConfigureAwait(false);
        foreach (var server in second.TimedOut.Where(s => !_heard.ContainsKey(s)))
        {
            _silent.TryAdd(server, 0);
        }

        return second.Answer ?? first.Error ?? second.Error ?? first.Best;
    }

    /// <summary>The outcome of one round of a query through the servers.</summary>
    /// <param name="Answer">
    /// The first usable answer (any response code but SERVFAIL and REFUSED, which another server may not give).
    /// </param>
    /// <param name="Error">The first SERVFAIL or REFUSED.</param>
    /// <param name="TimedOut">The servers that didn't answer over UDP.</param>
    /// <param name="Best">
    /// The response to report without a usable answer: the first SERVFAIL or REFUSED, else the first server that didn't
    /// answer (rather than, say, an IPv6 address this network can't reach), else the last failure.
    /// </param>
    private sealed record Round(WireResponse? Answer, WireResponse? Error, List<IPEndPoint> TimedOut, WireResponse Best);

    /// <summary>
    /// Asks the servers in turn until one gives a usable answer, and records which servers have responded.
    /// </summary>
    private async Task<Round> AskAsync(IReadOnlyList<IPEndPoint> servers, DnsWireClient wire, WireQuery query, CancellationToken cancellationToken)
    {
        WireResponse? error = null, lost = null, last = null;
        var timedOut = new List<IPEndPoint>();
        foreach (var server in servers)
        {
            last = await wire.QueryAsync(server, query, cancellationToken).ConfigureAwait(false);
            if (last.Responded)
            {
                _heard.TryAdd(server, 0);
                if (last.Rcode is not (2 or 5))
                {
                    return new Round(last, error, timedOut, last);
                }

                error ??= last;
            }
            else if (last.TimedOut)
            {
                timedOut.Add(server);
                lost ??= last;
            }
        }

        return new Round(null, error, timedOut, error ?? lost ?? last!);
    }
}

/// <summary>
/// Asks the zones' own name servers, starting at the root servers and following referrals (RD off), the way a resolver
/// does. Used when the resolver can't provide DNSSEC data, and to check each server. CNAMEs are followed so answers
/// look like a resolver's.
/// </summary>
/// <param name="client">Sends the queries.</param>
/// <param name="rootHints">The root server addresses (default: <see cref="RootHints.Addresses"/>).</param>
/// <param name="endpoint">Where to send queries for a server address (default: port 53).</param>
public sealed class AuthoritativeSource(DnsWireClient client, IReadOnlyList<IPAddress>? rootHints = null, Func<IPAddress, IPEndPoint>? endpoint = null)
    : IDnssecSource
{
    /// <summary>The most referrals followed for one query.</summary>
    private const int MaxReferrals = 24;
    /// <summary>
    /// The most addresses asked per query, and the most name servers looked up for a delegation without glue.
    /// </summary>
    private const int MaxServersTried = 4;

    /// <summary>
    /// How deep lookups of name server addresses may nest (name servers without glue in a zone whose name servers have
    /// none either, and so on).
    /// </summary>
    private const int MaxLookupDepth = 3;

    /// <summary>
    /// The addresses of each known zone's name servers: from the glue, or looked up (shared by the queries that need
    /// them).
    /// </summary>
    private readonly ConcurrentDictionary<DnsName, Task<List<IPAddress>>> _servers = new()
    {
        [DnsName.Root] = Task.FromResult(Order(rootHints ?? RootHints.Addresses)),
    };

    /// <summary>The name servers learned for each zone from referrals.</summary>
    private readonly ConcurrentDictionary<DnsName, List<DnsName>> _nameServers = new();

    /// <summary>The glue addresses learned from referrals, by name server.</summary>
    private readonly ConcurrentDictionary<DnsName, List<IPAddress>> _glue = new();
    private int _answered;
    private int _unanswered;

    /// <inheritdoc />
    public string Description => "the zones' authoritative name servers (queried directly, from the root down)";

    /// <summary>
    /// Gets the number of responses received, whatever they say, from any server on the way down: with none, this network
    /// doesn't let CertCheck reach the name servers.
    /// </summary>
    public int Answered => Volatile.Read(ref _answered);

    /// <summary>Gets the number of queries that no server answered.</summary>
    public int Unanswered => Volatile.Read(ref _unanswered);

    /// <summary>Returns the name servers learned for a zone from referrals, for the per-server checks.</summary>
    /// <param name="zone">The zone.</param>
    /// <returns>The name servers, or an empty list when no referral to the zone was seen.</returns>
    public IReadOnlyList<DnsName> NameServersOf(DnsName zone) => _nameServers.TryGetValue(zone, out var names) ? names : [];

    /// <summary>
    /// Returns the addresses the parent gave for a name server (glue), for a zone whose own servers don't answer.
    /// </summary>
    /// <param name="nameServer">The name server.</param>
    /// <returns>The addresses, or an empty list when no referral had any.</returns>
    public IReadOnlyList<IPAddress> GlueOf(DnsName nameServer) => _glue.TryGetValue(nameServer, out var addresses) ? addresses : [];

    /// <summary>
    /// Resolves the query from the root down, and follows a CNAME to another zone as a resolver would, putting the
    /// whole chain (up to <see cref="DnssecValidator.MaxChainSteps"/>) in one answer. When the servers of a CNAME's
    /// target don't answer, the response is SERVFAIL with the chain up to there and the error: the records at its end are
    /// unknown, not missing.
    /// </summary>
    /// <param name="name">The name to ask about.</param>
    /// <param name="type">The record type to ask for.</param>
    /// <param name="cancellationToken">Cancels the query.</param>
    /// <returns>The response, or why none arrived.</returns>
    public async Task<WireResponse> QueryAsync(DnsName name, int type, CancellationToken cancellationToken)
    {
        var response = await ResolveAsync(name, type, 0, cancellationToken).ConfigureAwait(false);
        if (response.Responded && response.Rcode == 0 && type != RrType.CNAME)
        {
            // Follow a CNAME to another zone, as a resolver would, and put the whole chain in one answer. The authority
            // sections are kept too: a CNAME expanded from a wildcard needs the proof that came with it.
            var answer = response.Answer.ToList();
            var authority = response.Authority.ToList();
            var current = name;
            for (var step = 0; step < DnssecValidator.MaxChainSteps; step++)
            {
                if (answer.Any(r => r.Owner == current && r.Type == type) || answer.FirstOrDefault(r => r.Owner == current && r.Type == RrType.CNAME) is not { } cname)
                {
                    break;
                }

                current = cname.AsName();
                if (answer.Any(r => r.Owner == current))
                {
                    continue;
                }

                var next = await ResolveAsync(current, type, 0, cancellationToken).ConfigureAwait(false);
                if (!next.Responded)
                {
                    response = response with
                    {
                        Message = new DnsMessage
                        {
                            Id = response.Message!.Id, IsResponse = true, Rcode = 2, QuestionName = name, QuestionType = type,
                            Answer = answer.ToList(), Authority = authority.ToList(), HasEdns = true, DnssecOk = response.Message.DnssecOk,
                        },
                        Error = $"{name} is an alias for {current}, and the servers for that name gave no answer: {next.Error}",
                    };
                    break;
                }

                answer.AddRange(next.Answer);
                authority.AddRange(next.Authority.Where(r => !authority.Any(a => a.SameData(r))).ToList());
                response = next with
                {
                    Query = response.Query,
                    Message = new DnsMessage
                    {
                        Id = next.Message!.Id, IsResponse = true, Authoritative = next.Message.Authoritative, Rcode = next.Message.Rcode,
                        QuestionName = name, QuestionType = type, Answer = answer.ToList(), Authority = authority.ToList(),
                        Additional = next.Message.Additional, HasEdns = true, DnssecOk = next.Message.DnssecOk,
                    },
                };
            }
        }

        if (!response.Responded)
        {
            Interlocked.Increment(ref _unanswered);
        }

        return response;
    }

    /// <summary>
    /// Resolves one query by following referrals down from the deepest zone already known above the name.
    /// </summary>
    /// <param name="name">The name to ask about.</param>
    /// <param name="type">The record type to ask for.</param>
    /// <param name="depth">
    /// 0 for a query of the caller's; 1 or more for a lookup of a name server's address, which a query (or a lookup) is
    /// waiting for.
    /// </param>
    /// <param name="cancellationToken">Cancels the query.</param>
    private async Task<WireResponse> ResolveAsync(DnsName name, int type, int depth, CancellationToken cancellationToken)
    {
        // Start at the deepest zone already known above the name (for DS, above the zone itself: the parent holds it).
        // A lookup only starts where the addresses are already known: the addresses still being looked up may be
        // waiting for it.
        var (zone, servers) = _servers
            .Where(z => (type == RrType.DS && !name.IsRoot ? name.IsBelow(z.Key) : name.IsAtOrBelow(z.Key)) &&
                        (z.Key.IsRoot || HasAddresses(z.Value) || (depth == 0 && !z.Value.IsCompleted)))
            .MaxBy(z => z.Key.LabelCount);
        var query = new WireQuery(name, type, Recursion: false, CheckingDisabled: true);
        WireResponse? response = null;
        for (var referral = 0; referral < MaxReferrals; referral++)
        {
            response = await AskAsync(zone, await AddressesAsync(servers, cancellationToken).ConfigureAwait(false), query, cancellationToken).ConfigureAwait(false);
            if (!response.Responded || response.Message!.Authoritative || response.Answer.Count > 0)
            {
                return response;
            }

            var child = response.Authority.Where(r => r.Type == RrType.NS && name.IsAtOrBelow(r.Owner) && r.Owner.IsBelow(zone))
                .Select(r => r.Owner).OrderByDescending(o => o.LabelCount).FirstOrDefault();
            if (child is null || (type == RrType.DS && child == name))
            {
                return response;
            }

            if (Learn(child, response, depth, cancellationToken) is not { } next)
            {
                // The child's name servers are being looked up, perhaps by the lookup this one is part of.
                return response;
            }

            (zone, servers) = (child, next);
        }

        return response!;
    }

    /// <summary>Records a delegation: its name servers, and their addresses from the glue or else looked up.</summary>
    /// <returns>
    /// The addresses; null for a lookup (<paramref name="depth"/> &gt; 0) when the delegation's addresses are still
    /// being looked up, since that lookup may be waiting for this one (glueless delegations whose name servers are in
    /// each other's zones).
    /// </returns>
    private Task<List<IPAddress>>? Learn(DnsName zone, WireResponse referral, int depth, CancellationToken cancellationToken)
    {
        var names = referral.Authority.Where(r => r.Type == RrType.NS && r.Owner == zone).Select(r => r.AsName()).Distinct().ToList();
        _nameServers[zone] = names;
        var glue = referral.Additional.Where(r => r.Type is RrType.A or RrType.AAAA && names.Contains(r.Owner)).Select(r => (r.Owner, Address: r.AsAddress())).Where(g => g.Address is not null).ToList();
        foreach (var server in glue.GroupBy(g => g.Owner, g => g.Address!))
        {
            _glue[server.Key] = server.ToList();
        }

        while (true)
        {
            var known = _servers.GetValueOrDefault(zone);
            if (known is not null && (HasAddresses(known) || !known.IsCompleted))
            {
                return known.IsCompleted || depth == 0 ? known : null;
            }

            // Not known, or the last lookup found nothing: look again. The lookup is created unstarted, so that only
            // the query that registers it starts it.
            var lookup = glue.Count > 0 ? null : new Task<Task<List<IPAddress>>>(() => ResolveServersAsync(zone, names, depth + 1, cancellationToken));
            var servers = lookup?.Unwrap() ?? Task.FromResult(Order(glue.Select(g => g.Address!)));
            if (known is null ? _servers.TryAdd(zone, servers) : _servers.TryUpdate(zone, servers, known))
            {
                lookup?.Start(TaskScheduler.Default);
                return servers;
            }
        }
    }

    /// <summary>
    /// Looks up the addresses of name servers that came without glue, through the known zones. Names in the zone itself
    /// are skipped (only the zone has their addresses, and it can't be reached without them), and lookups nested deeper
    /// than <see cref="MaxLookupDepth"/> give up.
    /// </summary>
    private async Task<List<IPAddress>> ResolveServersAsync(DnsName zone, List<DnsName> names, int depth, CancellationToken cancellationToken)
    {
        var addresses = new List<IPAddress>();
        if (depth > MaxLookupDepth)
        {
            return addresses;
        }

        foreach (var name in names.Where(n => !n.IsAtOrBelow(zone)).Take(MaxServersTried))
        {
            foreach (var type in new[] { RrType.A, RrType.AAAA })
            {
                var response = await ResolveAsync(name, type, depth, cancellationToken).ConfigureAwait(false);
                addresses.AddRange(response.Answer.Where(r => r.Owner == name && r.Type == type).Select(r => r.AsAddress()).OfType<IPAddress>());
            }

            if (addresses.Count > 0)
            {
                break;
            }
        }

        return Order(addresses);
    }

    /// <summary>
    /// Waits for the addresses of a zone's name servers; returns none when their lookup was cancelled with the query
    /// that started it.
    /// </summary>
    private static async Task<List<IPAddress>> AddressesAsync(Task<List<IPAddress>> servers, CancellationToken cancellationToken)
    {
        try
        {
            return await servers.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return [];
        }
    }

    /// <summary>Returns whether the addresses are known: from the glue, or from a lookup that found some.</summary>
    /// <remarks>
    /// A lookup that found none (or failed) is done again by the next query that needs it, since a lookup gives up on
    /// addresses that another one is still looking up.
    /// </remarks>
    private static bool HasAddresses(Task<List<IPAddress>> servers) => servers.IsCompletedSuccessfully && servers.Result.Count > 0;

    /// <summary>
    /// Asks up to <see cref="MaxServersTried"/> of the addresses of <paramref name="zone"/>'s name servers in turn, until
    /// one gives a usable answer: not SERVFAIL or REFUSED, and not that of a lame server, which says nothing about the
    /// name (see <see cref="IsLame"/>).
    /// </summary>
    private async Task<WireResponse> AskAsync(DnsName zone, List<IPAddress> servers, WireQuery query, CancellationToken cancellationToken)
    {
        WireResponse? last = null;
        foreach (var address in servers.Take(MaxServersTried))
        {
            var target = endpoint?.Invoke(address) ?? new IPEndPoint(address, 53);
            last = await client.QueryAsync(target, query, cancellationToken).ConfigureAwait(false);
            if (!last.Responded)
            {
                continue;
            }

            Interlocked.Increment(ref _answered);
            if (IsLame(zone, last))
            {
                last = last with { Message = null, Error = $"{DnsNames.FormatShort(target)} isn't authoritative for {zone} (lame delegation)" };
            }
            else if (last.Rcode is not (2 or 5))
            {
                return last;
            }
        }

        return last ?? new WireResponse(query, new IPEndPoint(IPAddress.None, 53), null, false, TimeSpan.Zero, $"no name server address is known for {query.Name}");
    }

    /// <summary>
    /// Returns whether a server asked for <paramref name="zone"/> gave an answer that says nothing about the name: not
    /// authoritative, without records, a referral to a zone below, or the SOA of a negative answer. Taking it for "no such
    /// records" would make a signed zone look broken, although its other servers work.
    /// </summary>
    private static bool IsLame(DnsName zone, WireResponse response) =>
        response.Rcode is 0 or 3 && !response.Message!.Authoritative && response.Answer.Count == 0 &&
        !response.Authority.Any(r => response.Query.Name.IsAtOrBelow(r.Owner) &&
                                     (r.Type == RrType.NS ? r.Owner.IsBelow(zone) : r.Type == RrType.SOA && r.Owner.IsAtOrBelow(zone)));

    /// <summary>Orders addresses IPv4 first (IPv6 often isn't routed), keeping the order given otherwise.</summary>
    private static List<IPAddress> Order(IEnumerable<IPAddress> addresses) =>
        addresses.OrderBy(a => a.AddressFamily == AddressFamily.InterNetworkV6 ? 1 : 0).ToList();
}

/// <summary>What to check on the DNSSEC page (and through the other pages).</summary>
public sealed record DnssecRequest
{
    /// <summary>
    /// Gets the name to check; a URL or e-mail address is accepted too, and an IP address becomes its reverse name.
    /// </summary>
    public required string Name { get; init; }
    /// <summary>Gets the record type to check (A by default).</summary>
    public int Type { get; init; } = RrType.A;

    /// <summary>Gets the DNS server to ask (empty: this computer's).</summary>
    public string? Server { get; init; }

    /// <summary>Gets the time to wait for each answer.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Gets a value indicating whether to ask the zones' own name servers when the resolver can't provide DNSSEC data.
    /// </summary>
    public bool FallBackToAuthoritative { get; init; } = true;

    /// <summary>
    /// Gets a value indicating whether to also ask every name server of the zone that holds the name directly (see
    /// <see cref="ZoneServerCheck"/>).
    /// </summary>
    public bool CheckServers { get; init; }

    /// <summary>Gets the time to check signature validity at (null: the current time).</summary>
    public DateTimeOffset? Now { get; init; }
}

/// <summary>
/// Runs the DNSSEC check: through the resolver first, and through the authoritative servers when the resolver gives no
/// usable DNSSEC data (it strips signatures or answers SERVFAIL even with CD).
/// </summary>
/// <param name="resolverFactory">
/// Creates the resolver source (default: <see cref="ResolverSource.CreateAsync"/>).
/// </param>
/// <param name="authoritativeFactory">Creates the authoritative source (default: from the root servers).</param>
/// <param name="anchors">The root trust anchors as DS records (default: <see cref="TrustAnchors.Root"/>).</param>
/// <param name="limits">The bounds for each validation (default: the <see cref="DnssecLimits"/> defaults).</param>
/// <param name="serverEndpoint">
/// Where to send queries for a name server address in the per-server checks (default: port 53).
/// </param>
public sealed class DnssecChecker(Func<DnsResolverOptions, CancellationToken, Task<IDnssecSource>>? resolverFactory = null,
    Func<TimeSpan, AuthoritativeSource>? authoritativeFactory = null, IReadOnlyList<WireRecord>? anchors = null, DnssecLimits? limits = null,
    Func<IPAddress, IPEndPoint>? serverEndpoint = null)
{
    /// <summary>
    /// Runs the DNSSEC check for a request, falling back to the authoritative servers and checking each name server
    /// when the request asks for it.
    /// </summary>
    /// <param name="request">What to check.</param>
    /// <param name="cancellationToken">Cancels the check.</param>
    /// <returns>The result.</returns>
    /// <exception cref="DnsInputException">The name or the DNS server is invalid.</exception>
    public async Task<DnssecResult> CheckAsync(DnssecRequest request, CancellationToken cancellationToken = default)
    {
        DnsName name;
        try
        {
            // Accepts a URL or e-mail address too; an IP address becomes its reverse name.
            name = DnsName.Parse(DnsLookup.ParseName(request.Name).Name);
        }
        catch (FormatException ex)
        {
            throw new DnsInputException($"'{request.Name}' is not a valid DNS name: {ex.Message}", ex);
        }

        var options = new DnsResolverOptions { Server = request.Server, Timeout = request.Timeout };
        var resolver = resolverFactory is null
            ? await ResolverSource.CreateAsync(options, cancellationToken).ConfigureAwait(false)
            : await resolverFactory(options, cancellationToken).ConfigureAwait(false);
        AuthoritativeSource? authoritative = null;
        AuthoritativeSource Authoritative() =>
            authoritative ??= authoritativeFactory?.Invoke(request.Timeout) ?? new AuthoritativeSource(new DnsWireClient(request.Timeout, udpAttempts: 1));

        var result = await new DnssecValidator(resolver, anchors, limits).ValidateAsync(name, request.Type, request.Now, cancellationToken).ConfigureAwait(false);
        if (result.Status == DnssecStatus.Indeterminate && request.FallBackToAuthoritative && NeedsFallback(result))
        {
            result = await FallBackAsync(name, request, resolver, result, Authoritative(), cancellationToken).ConfigureAwait(false);
        }

        return request.CheckServers ? await CheckServersAsync(name, request, result, Authoritative(), cancellationToken).ConfigureAwait(false) : result;
    }

    /// <summary>
    /// Validates again through the authoritative servers. Returns that result with a note on why, or, when no server
    /// answered, the resolver's result with a finding that this network blocks direct DNS queries.
    /// </summary>
    private async Task<DnssecResult> FallBackAsync(DnsName name, DnssecRequest request, IDnssecSource resolver, DnssecResult result,
        AuthoritativeSource authoritative, CancellationToken cancellationToken)
    {
        var direct = await new DnssecValidator(authoritative, anchors, limits).ValidateAsync(name, request.Type, request.Now, cancellationToken).ConfigureAwait(false);
        if (authoritative.Answered == 0)
        {
            var blocked = new Finding(Severity.Warning, FindingCode.DnssecOutboundBlocked, "The zones' own name servers couldn't be reached from this network",
                $"CertCheck tried to check DNSSEC by asking the root and the zones' name servers directly (because {Lower(result.Reason)}), but none answered. " +
                "This network probably only allows DNS through its own resolvers (outbound port 53 blocked). Choose a DNS server that returns DNSSEC data (e.g. 1.1.1.1 or 8.8.8.8), or run the check from another network.");
            return result with { Findings = [.. result.Findings, blocked] };
        }

        var note = new Finding(Severity.Info, FindingCode.DnssecIndeterminate, $"Checked through the zones' own name servers instead of {resolver.Description}",
            $"{resolver.Description} couldn't provide the DNSSEC data ({Lower(result.Reason)}), so CertCheck asked the root and the zones' authoritative name servers directly.");
        return direct with { Findings = [.. direct.Findings, note, .. result.Findings.Where(f => f.Code == FindingCode.DnssecNoSignatures)] };
    }

    /// <summary>
    /// Asks every name server of the zone that holds the name (see <see cref="ZoneServerCheck"/>), and adds the report
    /// and its findings to the result.
    /// </summary>
    private async Task<DnssecResult> CheckServersAsync(DnsName name, DnssecRequest request, DnssecResult result, AuthoritativeSource authoritative,
        CancellationToken cancellationToken)
    {
        var zone = result.NameZone?.Zone;
        if (zone is null || zone.IsRoot)
        {
            var soa = await authoritative.QueryAsync(name, RrType.SOA, cancellationToken).ConfigureAwait(false);
            zone = soa.Answer.Concat(soa.Authority).FirstOrDefault(r => r.Type == RrType.SOA && name.IsAtOrBelow(r.Owner))?.Owner;
        }

        if (zone is null || zone.IsRoot)
        {
            // None of the zone's servers gives its SOA record, which is what this check is there to explain: the parent's
            // referral names the zone and its servers.
            zone = Enumerable.Range(0, name.LabelCount).Select(i => name.Ancestor(name.LabelCount - i)).FirstOrDefault(z => authoritative.NameServersOf(z).Count > 0);
        }

        if (zone is null)
        {
            return result;
        }

        var link = result.Chain.FirstOrDefault(z => z.Zone == zone);
        var signed = link is not null && (link.Status is DnssecStatus.Secure or DnssecStatus.Bogus || link.Keys.Count > 0);
        var dsTags = link?.Status == DnssecStatus.Secure
            ? link.Keys.Where(k => k.MatchedByDs).Select(k => k.Data.KeyTag).Distinct().ToList()
            : [];
        var report = await new ZoneServerCheck(new DnsWireClient(request.Timeout, udpAttempts: 1), serverEndpoint)
            .CheckAsync(zone, authoritative, signed, dsTags, request.Now ?? DateTimeOffset.UtcNow, cancellationToken).ConfigureAwait(false);
        var findings = result.Findings.Concat(report.AllFindings).DistinctBy(f => (f.Code, f.Title)).ToList();
        if (findings.Count(f => f.Code == FindingCode.DnssecOutboundBlocked) > 1)
        {
            findings.Remove(findings.Last(f => f.Code == FindingCode.DnssecOutboundBlocked));
        }

        return result with { Servers = report, Findings = findings };
    }

    /// <summary>
    /// Returns whether the resolver gave no usable DNSSEC data (as opposed to a limit reached or a check that took too
    /// long).
    /// </summary>
    private static bool NeedsFallback(DnssecResult result) =>
        result.Findings.Any(f => f.Code == FindingCode.DnssecNoSignatures) ||
        // SERVFAIL even with CD, or REFUSED, for the name or a zone on the way.
        result.FailedQueryRcode is 2 or 5 ||
        // No answer at all for the name itself.
        result is { FailedQueryRcode: -1, Rcode: -1 };

    /// <summary>
    /// Lower-cases the first letter of a reason and drops its final period, to quote it inside a sentence.
    /// </summary>
    private static string Lower(string text) => text.Length == 0 ? text : char.ToLowerInvariant(text[0]) + text[1..].TrimEnd('.');
}
