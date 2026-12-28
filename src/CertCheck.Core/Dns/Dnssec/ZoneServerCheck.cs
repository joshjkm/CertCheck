using System.Globalization;
using System.Net;
using System.Net.Sockets;
using CertCheck.Core.Analysis;

namespace CertCheck.Core.Dns.Dnssec;

/// <summary>What one address of one name server answered.</summary>
public sealed record ServerResult
{
    /// <summary>Gets the name server's name.</summary>
    public required DnsName NameServer { get; init; }
    /// <summary>Gets the address that was asked.</summary>
    public required IPAddress Address { get; init; }

    /// <summary>Gets a value indicating whether the server answered over UDP.</summary>
    public bool Udp { get; init; }

    /// <summary>Gets a value indicating whether the server answered over TCP.</summary>
    public bool Tcp { get; init; }

    /// <summary>
    /// Gets a value indicating whether the server answered authoritatively (AA flag) for the zone, with its SOA record.
    /// </summary>
    public bool Authoritative { get; init; }

    /// <summary>Gets the SOA serial the server serves.</summary>
    public uint? SoaSerial { get; init; }

    /// <summary>Gets the SOA refresh time, in seconds.</summary>
    public uint? SoaRefresh { get; init; }

    /// <summary>Gets the key tags of the DNSKEY set this server serves.</summary>
    public IReadOnlyList<int> KeyTags { get; init; } = [];

    /// <summary>
    /// Gets how the server's signatures check out (over the DNSKEY set with its own keys, and over the SOA; one valid
    /// signature per RRset is enough), when they could be checked.
    /// </summary>
    /// <remarks>Never <see cref="SignatureState.Valid"/> while one of the RRsets has no signature.</remarks>
    public SignatureState? Signatures { get; init; }

    /// <summary>Gets when the server's signatures expire (the earliest of the valid ones).</summary>
    public DateTimeOffset? SignaturesExpire { get; init; }

    /// <summary>Gets why the server couldn't be asked, or what it sent instead of an answer (e.g. "REFUSED").</summary>
    public string? Problem { get; init; }

    /// <summary>Gets the problems found with this server.</summary>
    public IReadOnlyList<Finding> Findings { get; init; } = [];

    /// <summary>Gets the highest severity among the findings (<c>Ok</c> when there are none).</summary>
    public Severity Severity => Findings.Select(f => f.Severity).DefaultIfEmpty(Severity.Ok).Max();

    /// <summary>Gets the server as display text, e.g. "ns1.example.com (192.0.2.53)".</summary>
    public string Label => $"{NameServer} ({Address})";
}

/// <summary>The check of every name server of one zone.</summary>
/// <param name="Zone">The zone checked.</param>
/// <param name="ParentNameServers">The name servers the parent delegates to (from its referral).</param>
/// <param name="ZoneNameServers">The name servers the zone itself lists (its NS records).</param>
/// <param name="Servers">The result for each address checked.</param>
/// <param name="Findings">The findings about the zone as a whole.</param>
/// <param name="SkippedAddresses">
/// The number of addresses left unchecked because of <see cref="ZoneServerCheck.MaxAddresses"/>.
/// </param>
public sealed record ZoneServerReport(DnsName Zone, IReadOnlyList<DnsName> ParentNameServers, IReadOnlyList<DnsName> ZoneNameServers,
    IReadOnlyList<ServerResult> Servers, IReadOnlyList<Finding> Findings, int SkippedAddresses)
{
    /// <summary>Gets the findings about the zone, followed by those of each server.</summary>
    public IEnumerable<Finding> AllFindings => Findings.Concat(Servers.SelectMany(s => s.Findings));
}

/// <summary>
/// Asks every address of every name server of a zone directly (no recursion): does it answer over UDP and TCP, is it
/// authoritative, which SOA serial and DNSKEY set does it serve, and do its signatures check out. Problems that only
/// some servers have (a stale or broken secondary, a lame delegation) are invisible through a resolver, which picks one
/// server.
/// </summary>
/// <param name="client">Sends the queries (its timeout applies to each).</param>
/// <param name="endpoint">Where to send queries for a server address (default: port 53).</param>
public sealed class ZoneServerCheck(DnsWireClient client, Func<IPAddress, IPEndPoint>? endpoint = null)
{
    /// <summary>The most name server addresses checked for one zone.</summary>
    public const int MaxAddresses = 16;
    /// <summary>The most addresses checked at the same time.</summary>
    public const int MaxConcurrent = 8;

    /// <summary>
    /// Checks the servers of <paramref name="zone"/>, found through <paramref name="source"/> (a walk from the root).
    /// </summary>
    /// <param name="zone">The zone whose servers to check.</param>
    /// <param name="source">The source that finds the name servers and their addresses.</param>
    /// <param name="signed">
    /// Whether the zone is signed (DNSSEC secure or failing), so its servers must serve signatures.
    /// </param>
    /// <param name="dsKeyTags">
    /// The key tags the parent's DS records point to (a server must publish one of them).
    /// </param>
    /// <param name="now">The time to check signature validity at.</param>
    /// <param name="cancellationToken">Cancels the check.</param>
    /// <returns>The report on every server and on the zone as a whole.</returns>
    public async Task<ZoneServerReport> CheckAsync(DnsName zone, AuthoritativeSource source, bool signed, IReadOnlyCollection<int> dsKeyTags,
        DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        // The walk learns the parent's delegation; the zone's own NS records come from its servers.
        var nsResponse = await source.QueryAsync(zone, RrType.NS, cancellationToken).ConfigureAwait(false);
        var zoneNs = nsResponse.Answer.Where(r => r.Type == RrType.NS && r.Owner == zone).Select(r => r.AsName()).Distinct().ToList();
        var parentNs = source.NameServersOf(zone).ToList();
        var findings = new List<Finding>();
        if (!nsResponse.Responded && source.Answered == 0)
        {
            findings.Add(new Finding(Severity.Warning, FindingCode.DnssecOutboundBlocked, "The zone's name servers couldn't be checked from this network",
                "No root or zone name server answered CertCheck's direct queries. This network probably only allows DNS through its own resolvers (outbound port 53 blocked)."));
            return new ZoneServerReport(zone, parentNs, zoneNs, [], findings, 0);
        }

        var names = parentNs.Union(zoneNs).ToList();
        var targets = new List<(DnsName Name, IPAddress Address)>();
        foreach (var name in names)
        {
            if (nsResponse.Rcode != 0 && source.GlueOf(name) is { Count: > 0 } glue)
            {
                // The zone's servers fail, so asking them for their own addresses would too: use the parent's.
                targets.AddRange(glue.Select(a => (name, a)));
                continue;
            }

            foreach (var type in new[] { RrType.A, RrType.AAAA })
            {
                var response = await source.QueryAsync(name, type, cancellationToken).ConfigureAwait(false);
                targets.AddRange(response.Answer.Where(r => r.Type == type && r.Owner == name).Select(r => r.AsAddress()).OfType<IPAddress>()
                    .Select(a => (name, a)));
            }
        }

        targets = targets.DistinctBy(t => (t.Name, t.Address)).ToList();
        var skipped = Math.Max(0, targets.Count - MaxAddresses);
        using var gate = new SemaphoreSlim(MaxConcurrent);
        var checks = targets.Take(MaxAddresses).Select(t => CheckServerAsync(zone, t.Name, t.Address, signed, dsKeyTags, now, gate, cancellationToken)).ToList();
        var servers = (await Task.WhenAll(checks).ConfigureAwait(false)).ToList();

        ZoneFindings(zone, parentNs, zoneNs, servers, names, targets.Count, findings);
        if (skipped > 0)
        {
            findings.Add(new Finding(Severity.Info, FindingCode.DnssecServerUnreachable, $"{skipped} name server addresses of {zone} not checked",
                $"Only the first {MaxAddresses} addresses are checked, to keep the check's time bounded."));
        }

        return new ZoneServerReport(zone, parentNs, zoneNs, servers, findings, skipped);
    }

    /// <summary>
    /// Asks one address for the zone's SOA over UDP and over TCP, and for its DNSKEY set, then evaluates the answers.
    /// </summary>
    private async Task<ServerResult> CheckServerAsync(DnsName zone, DnsName name, IPAddress address, bool signed, IReadOnlyCollection<int> dsKeyTags,
        DateTimeOffset now, SemaphoreSlim gate, CancellationToken cancellationToken)
    {
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var target = endpoint?.Invoke(address) ?? new IPEndPoint(address, 53);
            var soa = await client.QueryAsync(target, new WireQuery(zone, RrType.SOA, Recursion: false, CheckingDisabled: false), cancellationToken).ConfigureAwait(false);
            var tcp = await client.QueryAsync(target, new WireQuery(zone, RrType.SOA, Recursion: false, CheckingDisabled: false), cancellationToken, tcpOnly: true)
                .ConfigureAwait(false);
            WireResponse? keys = null;

            // The server answered, so an unanswered DNSKEY query is most likely a lost packet: ask once more.
            for (var attempt = 0; attempt < 2 && (soa.Responded || tcp.Responded) && keys is not { Responded: true }; attempt++)
            {
                keys = await client.QueryAsync(target, new WireQuery(zone, RrType.DNSKEY, Recursion: false, CheckingDisabled: false), cancellationToken, tcpOnly: !soa.Responded)
                    .ConfigureAwait(false);
            }

            try
            {
                return Evaluate(zone, name, address, soa, tcp, keys, signed, dsKeyTags, now);
            }
            catch (FormatException ex)
            {
                // A record CertCheck can't read: report this server instead of failing the whole check.
                var label = $"{name} ({address})";
                return new ServerResult
                {
                    NameServer = name, Address = address, Udp = soa.Responded, Tcp = tcp.Responded, Problem = "malformed answer",
                    Findings = [new Finding(Severity.Warning, FindingCode.DnssecServerUnreachable, $"{label} sent a malformed answer",
                        $"{ex.Message} CertCheck couldn't check this server; resolvers that get the same answer fail or try another server.")],
                };
            }
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>
    /// Evaluates one address's answers: whether it answers and is authoritative, its SOA serial and keys and, for a
    /// signed zone, its signatures.
    /// </summary>
    private static ServerResult Evaluate(DnsName zone, DnsName name, IPAddress address, WireResponse udp, WireResponse tcp, WireResponse? keys, bool signed,
        IReadOnlyCollection<int> dsKeyTags, DateTimeOffset now)
    {
        var result = new ServerResult { NameServer = name, Address = address, Udp = udp.Responded, Tcp = tcp.Responded };
        var label = $"{name} ({address})";
        var findings = new List<Finding>();
        var answer = udp.Responded ? udp : tcp;
        if (!answer.Responded)
        {
            return result with
            {
                Problem = udp.Error ?? "no answer",
                Findings = [new Finding(Severity.Warning, FindingCode.DnssecServerUnreachable, $"{label} doesn't answer",
                    $"{udp.Error ?? "No answer"}. Resolvers that pick this server wait for a timeout and try another one, which slows lookups; if every server of the zone fails this way, the zone is unreachable.")],
            };
        }

        if (answer.Rcode != 0 || !answer.Message!.Authoritative || !answer.Answer.Any(r => r.Type == RrType.SOA && r.Owner == zone))
        {
            var what = answer.Rcode != 0 ? answer.StatusText : !answer.Message!.Authoritative ? "a non-authoritative answer" : "no SOA record";
            return result with
            {
                Problem = what,
                Findings = [new Finding(Severity.Error, FindingCode.DnssecLameServer, $"{label} isn't authoritative for {zone} (lame delegation)",
                    $"It answered {what} instead of the zone's SOA record. Resolvers that ask it get errors or wrong answers. Remove it from the NS records (at the parent and in the zone), or load the zone on it.")],
            };
        }

        var soa = answer.Answer.First(r => r.Type == RrType.SOA && r.Owner == zone);
        var keySet = keys?.Answer.Where(r => r.Type == RrType.DNSKEY && r.Owner == zone).ToList() ?? [];
        var tags = keySet.Select(k => TryParse(k.AsDnsKey)).OfType<DnsKeyData>().Select(k => k.KeyTag).Distinct().Order().ToList();
        result = result with { Authoritative = true, SoaSerial = soa.AsSoa().Serial, SoaRefresh = soa.AsSoa().Refresh, KeyTags = tags };

        if (udp.Responded && !tcp.Responded)
        {
            findings.Add(new Finding(Severity.Warning, FindingCode.DnssecServerNoTcp, $"{label} doesn't answer over TCP",
                $"{tcp.Error}. Answers that don't fit in a UDP packet (large DNSKEY sets, many records) need TCP; without it, resolvers can't get them from this server. Allow TCP port 53 to it."));
        }
        else if (!udp.Responded && tcp.Responded)
        {
            findings.Add(new Finding(Severity.Warning, FindingCode.DnssecServerUnreachable, $"{label} only answers over TCP",
                $"Over UDP: {udp.Error}. Almost all DNS queries use UDP; check the firewall in front of this server."));
        }

        if (signed)
        {
            // Records CertCheck can't read are skipped, as a validator would.
            var sigs = answer.Answer.Concat(keys?.Answer ?? []).Where(r => r.Type == RrType.RRSIG)
                .Select(r => (Record: r, Data: TryParse(r.AsRrsig))).Where(s => s.Data is not null).ToList();
            if (keys is { Responded: false })
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.DnssecServerUnreachable, $"{label} didn't answer the DNSKEY query",
                    $"{keys.Error ?? "No answer"}, also when asked again, so its signatures couldn't be checked. If it keeps failing, validators that pick this server can't get {zone}'s keys from it."));
            }
            else if (sigs.Count == 0)
            {
                findings.Add(new Finding(Severity.Error, FindingCode.DnssecServerNoSignatures, $"{label} serves no DNSSEC signatures",
                    $"{zone} is signed, but this server returned no RRSIG records although CertCheck asked for them (DO flag). Validators that reach it fail. It may run an old copy of the zone, or a DNS server without DNSSEC support."));
            }
            else
            {
                // Each RRset on its own: one valid signature is enough for validators (RFC 4035 §5.3.3), so another one
                // (e.g. left over from a retired key) doesn't count against it, but an RRset without any signature
                // does.
                var states = new List<SignatureState>();
                var unsigned = new List<string>();
                var expiries = new List<DateTimeOffset>();
                foreach (var (rrset, type) in new[] { (keySet, RrType.DNSKEY), (new List<WireRecord> { soa }, RrType.SOA) })
                {
                    if (rrset.Count == 0)
                    {
                        // No DNSKEY records: the SOA's signatures show that (key not found).
                        continue;
                    }

                    var covering = sigs.Where(s => s.Data!.TypeCovered == type).ToList();
                    if (covering.Count == 0)
                    {
                        unsigned.Add(RrType.Name(type));
                        continue;
                    }

                    var checks = covering.Select(s => (s.Data, State: RrsigCheck.Check(s.Record, rrset, keySet, now, out _))).ToList();
                    var valid = checks.Where(c => c.State == SignatureState.Valid).ToList();
                    states.Add(valid.Count > 0 ? SignatureState.Valid : Worst(checks.Select(c => c.State)));
                    expiries.AddRange(valid.Select(c => c.Data!.ExpirationDate(now)));
                }

                if (unsigned.Count > 0)
                {
                    findings.Add(new Finding(Severity.Error, FindingCode.DnssecServerNoSignatures, $"{label} serves no signatures for {zone}'s {string.Join(" and ", unsigned)} records",
                        $"{zone} is signed, but this server returned its {string.Join(" and ", unsigned)} records without RRSIG records although CertCheck asked for them (DO flag). Validators that reach it fail. It may run an old or partly signed copy of the zone."));
                }

                // "Valid" would hide an RRset without signatures, so there is no state then (the finding says what is
                // missing).
                var worst = states.Count == 0 ? (SignatureState?)null : Worst(states);
                result = result with
                {
                    Signatures = worst == SignatureState.Valid && unsigned.Count > 0 ? null : worst,
                    SignaturesExpire = worst == SignatureState.Valid && expiries.Count > 0 ? expiries.Min() : null,
                };
                if (worst == SignatureState.UnsupportedAlgorithm)
                {
                    findings.Add(new Finding(Severity.Info, FindingCode.DnssecUnsupportedAlgorithm, $"{label}: signatures not checked (unsupported algorithm)",
                        $"The signatures this server returns for {zone}'s SOA or DNSKEY records use an algorithm CertCheck can't verify, so it can't tell whether they are valid."));
                }
                else if (worst is { } state && state != SignatureState.Valid)
                {
                    findings.Add(new Finding(Severity.Error, FindingCode.DnssecServerBadSignatures, $"{label} serves signatures that don't validate ({DnssecReport.StateText(state)})",
                        $"The signatures this server returns for {zone}'s SOA or DNSKEY records are {DnssecReport.StateText(state)}. Validators that reach this server fail, so the zone works for some users and not others. " +
                        "Typical for a secondary that stopped transferring the zone (check its zone transfers and SOA serial), or a signer that stopped re-signing."));
                }
            }

            if (dsKeyTags.Count > 0 && keySet.Count > 0 && !dsKeyTags.Any(tags.Contains))
            {
                findings.Add(new Finding(Severity.Error, FindingCode.DnssecServerKeyMismatch, $"{label} doesn't publish the key the DS points to",
                    $"The parent's DS records point to key {string.Join(", ", dsKeyTags)}, but this server serves keys {string.Join(", ", tags)}. Validators that reach it fail. It serves an old or different copy of the zone."));
            }
        }

        return result with { Findings = findings };
    }

    /// <summary>
    /// Returns the most serious of the states: failures first, then signatures CertCheck can't verify, then valid.
    /// </summary>
    private static SignatureState Worst(IEnumerable<SignatureState> states)
    {
        var all = states.ToHashSet();
        foreach (var state in new[]
                 {
                     SignatureState.Expired, SignatureState.NotYetValid, SignatureState.BadSignature, SignatureState.KeyNotFound, SignatureState.Mismatch,
                     SignatureState.UnsupportedAlgorithm,
                 })
        {
            if (all.Contains(state))
            {
                return state;
            }
        }

        return SignatureState.Valid;
    }

    /// <summary>Runs a record data parser, returning null when the data is malformed.</summary>
    /// <typeparam name="T">The type of the parsed data.</typeparam>
    /// <param name="parse">The parser to run.</param>
    /// <returns>The parsed data, or null.</returns>
    private static T? TryParse<T>(Func<T> parse) where T : class
    {
        try
        {
            return parse();
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>Formats a duration in seconds as hours (from one hour up) or minutes.</summary>
    private static string TimeText(uint seconds) =>
        seconds >= 3600 ? $"{(seconds / 3600.0).ToString("0.#", CultureInfo.InvariantCulture)} hours" : $"{(seconds / 60).ToString(CultureInfo.InvariantCulture)} minutes";

    /// <summary>
    /// Adds the findings about the zone as a whole: no name servers or addresses, no server answering for it, NS sets,
    /// SOA serials or DNSKEY sets that differ, no IPv6 address, and IPv6 failures on a network without IPv6.
    /// </summary>
    private static void ZoneFindings(DnsName zone, List<DnsName> parentNs, List<DnsName> zoneNs, List<ServerResult> servers, List<DnsName> names,
        int addressCount, List<Finding> findings)
    {
        if (names.Count == 0)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.DnssecLameServer, $"No name servers found for {zone}",
                "Neither the parent's delegation nor the zone lists name servers that CertCheck could find."));
            return;
        }

        if (addressCount == 0)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.DnssecServerUnreachable, $"The name servers of {zone} have no addresses",
                $"{string.Join(", ", names)}: none of these names resolves to an IP address, so the zone can't be reached."));
            return;
        }

        var answering = servers.Where(s => s.Authoritative).ToList();
        if (servers.Count > 0 && answering.Count == 0)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.DnssecServerUnreachable, $"None of {zone}'s name servers answers for it",
                $"Every address of {string.Join(", ", names)} failed or wasn't authoritative. The zone is unreachable, or this network blocks DNS to these servers."));
        }

        if (parentNs.Count > 0 && zoneNs.Count > 0 && !parentNs.ToHashSet().SetEquals(zoneNs))
        {
            findings.Add(new Finding(Severity.Warning, FindingCode.DnssecNsMismatch, $"The parent and {zone} list different name servers",
                $"The parent delegates to {string.Join(", ", parentNs)}; the zone's own NS records list {string.Join(", ", zoneNs)}. Resolvers use either set, so a server on only one list gets less (or no) traffic, and one that is gone causes timeouts. Update the NS records at the registrar or in the zone so they match."));
        }

        var serials = answering.Where(s => s.SoaSerial is not null).GroupBy(s => s.SoaSerial!.Value).ToList();
        if (serials.Count > 1)
        {
            // Servers update at slightly different moments (large providers constantly), so one look can't tell a
            // lagging secondary from a change on its way: report it as Info, with how long is too long. Bad signatures
            // from a stale server are an error of their own.
            var refresh = answering.Select(s => s.SoaRefresh).FirstOrDefault(r => r is not null);
            var within = refresh is { } seconds ? $" (the SOA refresh time, {TimeText(seconds)})" : string.Empty;
            findings.Add(new Finding(Severity.Info, FindingCode.DnssecSerialMismatch, $"{zone}'s name servers serve different SOA serials",
                string.Join("; ", serials.Select(g => $"{g.Key.ToString(CultureInfo.InvariantCulture)} from {string.Join(", ", g.Select(s => s.Label))}")) +
                $". Normal right after a change. If it stays different for longer than secondaries need to catch up{within}, a server isn't receiving updates and serves old data: check its zone transfers (NOTIFY, AXFR / IXFR, TSIG, firewall)."));
        }

        var keySets = answering.Where(s => s.KeyTags.Count > 0).GroupBy(s => string.Join(",", s.KeyTags)).ToList();
        if (keySets.Count > 1)
        {
            findings.Add(new Finding(Severity.Warning, FindingCode.DnssecKeySetMismatch, $"{zone}'s name servers serve different DNSKEY sets",
                string.Join("; ", keySets.Select(g => $"keys {g.Key} from {string.Join(", ", g.Select(s => s.Label))}")) +
                ". During a key rollover this is brief; otherwise a server serves an old copy of the zone, and validators that reach it may fail."));
        }

        if (!servers.Any(s => s.Address.AddressFamily == AddressFamily.InterNetworkV6))
        {
            findings.Add(new Finding(Severity.Info, FindingCode.DnssecNoIpv6NameServer, $"None of {zone}'s name servers has an IPv6 address",
                "IPv6-only resolvers can't reach the zone directly (most still can, through IPv4). Consider adding IPv6 addresses to the name servers."));
        }

        // An IPv6 address that fails while IPv4 addresses answer usually means this network has no IPv6: say so once
        // instead.
        var ipv6Failures = servers.Where(s => !s.Udp && !s.Tcp && s.Address.AddressFamily == AddressFamily.InterNetworkV6).ToList();
        if (ipv6Failures.Count > 0 && ipv6Failures.Count == servers.Count(s => s.Address.AddressFamily == AddressFamily.InterNetworkV6) &&
            answering.Any(s => s.Address.AddressFamily == AddressFamily.InterNetwork))
        {
            for (var i = 0; i < servers.Count; i++)
            {
                if (ipv6Failures.Contains(servers[i]))
                {
                    servers[i] = servers[i] with { Findings = [] };
                }
            }

            findings.Add(new Finding(Severity.Info, FindingCode.DnssecServerUnreachable, $"The IPv6 addresses of {zone}'s name servers didn't answer",
                "Their IPv4 addresses did, so this network probably has no IPv6. Check from an IPv6-capable network if the servers should be reachable over IPv6."));
        }
    }
}
