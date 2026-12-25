using System.Globalization;

namespace CertCheck.Core.Dns.Dnssec;

/// <summary>Whether a negative answer (or a wildcard expansion) is proven by NSEC or NSEC3 records.</summary>
public enum DenialOutcome
{
    /// <summary>The records prove it.</summary>
    Proven,

    /// <summary>
    /// Proven only up to an NSEC3 opt-out range: an unsigned delegation may exist there, so the answer is insecure.
    /// </summary>
    OptOut,

    /// <summary>The proof is missing or wrong.</summary>
    Bogus,

    /// <summary>The proof can't be checked (an unknown hash algorithm, or too many iterations).</summary>
    Indeterminate,
}

/// <summary>The outcome of a denial-of-existence check, with the reason for it.</summary>
/// <param name="Outcome">What the records prove.</param>
/// <param name="Reason">The explanation of the outcome, as a sentence fragment without a final period.</param>
/// <param name="Kind">The kind of records the proof uses: "NSEC", "NSEC3" or "none".</param>
/// <param name="Parameters">The NSEC3 parameters used (null for NSEC).</param>
public sealed record DenialResult(DenialOutcome Outcome, string Reason, string Kind, Nsec3ParamData? Parameters = null)
{
    /// <summary>
    /// Gets a value indicating whether the records show an unsigned delegation at the name: it has NS records and no DS.
    /// Without it, a proof that there is no DS doesn't make the name an unsigned zone (RFC 6840 §4.4).
    /// </summary>
    public bool IsDelegation { get; init; }
}

/// <summary>
/// Checks authenticated denial of existence (RFC 4035 §5.4 for NSEC, RFC 5155 §8 for NSEC3). The records passed in must
/// already have valid signatures from the zone's keys; only what they prove is checked here.
/// </summary>
public static class Denial
{
    /// <summary>The highest NSEC3 iteration count that is computed (RFC 5155 §10.3 allows at most 2,500).</summary>
    public const int MaxIterations = 2500;

    /// <summary>
    /// Checks the proof that <paramref name="name"/> doesn't exist (NXDOMAIN) and that no wildcard could have answered
    /// it.
    /// </summary>
    /// <param name="name">The name the answer says doesn't exist.</param>
    /// <param name="zone">The zone whose keys signed the records.</param>
    /// <param name="records">The verified records of the answer; only its NSEC or NSEC3 records are used.</param>
    /// <returns>What the records prove.</returns>
    public static DenialResult NameError(DnsName name, DnsName zone, IReadOnlyList<WireRecord> records) =>
        Use(records, zone,
            nsec => NsecNameError(name, nsec),
            nsec3 => nsec3.NameError(name));

    /// <summary>
    /// Checks the proof that <paramref name="name"/> has no <paramref name="type"/> records (NODATA), including empty
    /// non-terminals, wildcard NODATA and, for DS, an unsigned delegation.
    /// </summary>
    /// <param name="name">The name queried.</param>
    /// <param name="type">The record type the answer says doesn't exist at <paramref name="name"/>.</param>
    /// <param name="zone">The zone whose keys signed the records.</param>
    /// <param name="records">The verified records of the answer; only its NSEC or NSEC3 records are used.</param>
    /// <returns>What the records prove.</returns>
    public static DenialResult NoData(DnsName name, int type, DnsName zone, IReadOnlyList<WireRecord> records) =>
        Use(records, zone,
            nsec => NsecNoData(name, type, nsec),
            nsec3 => nsec3.NoData(name, type));

    /// <summary>
    /// Checks the proof that an answer expanded from a wildcard was right: <paramref name="name"/> itself doesn't
    /// exist, nor does any name closer to it than the wildcard (RFC 4035 §5.3.4, RFC 5155 §8.8).
    /// </summary>
    /// <param name="name">The owner name of the answer.</param>
    /// <param name="labels">The label count of the RRSIG over the answer, which locates the wildcard.</param>
    /// <param name="zone">The zone whose keys signed the records.</param>
    /// <param name="records">The verified records of the answer; only its NSEC or NSEC3 records are used.</param>
    /// <returns>What the records prove.</returns>
    public static DenialResult WildcardAnswer(DnsName name, int labels, DnsName zone, IReadOnlyList<WireRecord> records) =>
        Use(records, zone,
            nsec => NsecWildcardAnswer(name, labels, nsec),
            nsec3 => nsec3.WildcardAnswer(name, labels));

    /// <summary>
    /// Runs the NSEC check when the records include NSEC records at or below the zone, and otherwise the NSEC3 check
    /// over the zone's NSEC3 records (those one label below the apex).
    /// </summary>
    private static DenialResult Use(IReadOnlyList<WireRecord> records, DnsName zone, Func<List<Nsec>, DenialResult> withNsec,
        Func<Nsec3Set, DenialResult> withNsec3)
    {
        var nsec = records.Where(r => r.Type == RrType.NSEC && r.Owner.IsAtOrBelow(zone))
            .Select(r => TryParse(() => new Nsec(r.Owner, r.AsNsec()))).OfType<Nsec>().ToList();
        if (nsec.Count > 0)
        {
            return withNsec(nsec);
        }

        var nsec3 = records.Where(r => r.Type == RrType.NSEC3 && r.Owner.LabelCount == zone.LabelCount + 1 && r.Owner.Parent == zone).ToList();
        if (nsec3.Count == 0)
        {
            return new DenialResult(DenialOutcome.Bogus, "the answer has no NSEC or NSEC3 records to prove it", "none");
        }

        var set = Nsec3Set.Create(nsec3, zone, out var problem);
        return set is null ? new DenialResult(DenialOutcome.Indeterminate, problem!, "NSEC3") : withNsec3(set);
    }

    // ---- NSEC ----

    /// <summary>
    /// Checks an NXDOMAIN proof made of NSEC records: an NSEC covers the name, none comes from a delegation or DNAME
    /// above it, and another proves there is no wildcard at the closest encloser.
    /// </summary>
    private static DenialResult NsecNameError(DnsName name, List<Nsec> nsec)
    {
        var cover = nsec.FirstOrDefault(n => n.Covers(name));
        if (cover is null)
        {
            return Fail("NSEC", $"no NSEC record proves that {name} doesn't exist");
        }

        if (cover.Data.Next.IsBelow(name))
        {
            return Fail("NSEC", $"the NSEC record at {cover.Owner} shows that {name} exists (it has names below it), yet the answer says it doesn't");
        }

        if (nsec.FirstOrDefault(n => n.IsDelegationAbove(name) || n.IsDnameAbove(name)) is { } cut)
        {
            return Fail("NSEC", $"the NSEC at {cut.Owner} is from the parent side of a delegation (or a DNAME), so it can't prove anything about {name}");
        }

        var closest = ClosestEncloser(name, cover);
        var wildcard = closest.Prepend("*");
        if (nsec.Any(n => n.Owner == wildcard))
        {
            return Fail("NSEC", $"the wildcard {wildcard} exists, so {name} should have been answered from it");
        }

        return nsec.Any(n => n.Covers(wildcard))
            ? Ok("NSEC", $"{name} doesn't exist, and there is no wildcard {wildcard}")
            : Fail("NSEC", $"no NSEC record proves that there is no wildcard {wildcard}");
    }

    /// <summary>Checks with NSEC records that a wildcard expansion was right (RFC 4035 §5.3.4).</summary>
    /// <remarks>
    /// An NSEC must cover <paramref name="name"/>, and the closest name that exists above it must be the wildcard's
    /// parent. A name in between (one that exists closer to <paramref name="name"/>) would sort between the wildcard
    /// and <paramref name="name"/>, so the covering NSEC would start at or below it.
    /// </remarks>
    private static DenialResult NsecWildcardAnswer(DnsName name, int labels, List<Nsec> nsec)
    {
        if (nsec.FirstOrDefault(n => n.IsDelegationAbove(name) || n.IsDnameAbove(name)) is { } cut)
        {
            return Fail("NSEC", $"the NSEC at {cut.Owner} is from the parent side of a delegation (or a DNAME), so it can't prove anything about {name}");
        }

        var cover = nsec.FirstOrDefault(n => n.Covers(name));
        if (cover is null)
        {
            return Fail("NSEC", $"the answer for {name} was expanded from a wildcard, but no NSEC proves that {name} itself doesn't exist");
        }

        var parent = name.Ancestor(labels);
        var closest = ClosestEncloser(name, cover);
        return closest == parent
            ? Ok("NSEC", $"{name} doesn't exist, so the wildcard answer is right")
            : Fail("NSEC", $"the answer for {name} was expanded from the wildcard {parent.Prepend("*")}, but the NSEC record at {cover.Owner} shows that the closest name that exists is {closest}, not {parent}");
    }

    /// <summary>
    /// Checks a NODATA proof made of NSEC records: an NSEC at the name whose type bitmap lacks the type, an empty
    /// non-terminal, or an NSEC at the matching wildcard whose type bitmap lacks the type.
    /// </summary>
    private static DenialResult NsecNoData(DnsName name, int type, List<Nsec> nsec)
    {
        if (nsec.FirstOrDefault(n => n.Owner == name) is { } match)
        {
            return TypesProve(match.Types, name, type, "NSEC");
        }

        var cover = nsec.FirstOrDefault(n => n.Covers(name));
        if (cover is not null && cover.Data.Next.IsBelow(name))
        {
            return Ok("NSEC", $"{name} is an empty non-terminal (it has names below it but no records)");
        }

        if (cover is not null)
        {
            var wildcard = ClosestEncloser(name, cover).Prepend("*");
            if (nsec.FirstOrDefault(n => n.Owner == wildcard) is { } wildcardMatch)
            {
                var proof = TypesProve(wildcardMatch.Types, wildcard, type, "NSEC");
                return proof.Outcome == DenialOutcome.Proven
                    ? Ok("NSEC", $"{name} only matches the wildcard {wildcard}, which has no {RrType.Name(type)} records")
                    : proof;
            }
        }

        return Fail("NSEC", $"no NSEC record proves that {name} has no {RrType.Name(type)} records");
    }

    /// <summary>
    /// Returns the closest encloser, the longest name above <paramref name="name"/> that exists: the deeper of its
    /// common ancestors with the covering NSEC's owner and next name.
    /// </summary>
    private static DnsName ClosestEncloser(DnsName name, Nsec cover)
    {
        var a = CommonAncestor(name, cover.Owner);
        var b = CommonAncestor(name, cover.Data.Next);
        return a.LabelCount >= b.LabelCount ? a : b;
    }

    /// <summary>
    /// Returns the longest name that both <paramref name="a"/> and <paramref name="b"/> are at or below.
    /// </summary>
    private static DnsName CommonAncestor(DnsName a, DnsName b)
    {
        for (var labels = Math.Min(a.LabelCount, b.LabelCount); labels >= 0; labels--)
        {
            var candidate = a.Ancestor(labels);
            if (b.IsAtOrBelow(candidate))
            {
                return candidate;
            }
        }

        return DnsName.Root;
    }

    /// <summary>Returns what a matching NSEC or NSEC3 type bitmap proves for a NODATA answer.</summary>
    /// <remarks>
    /// For DS the record must come from the parent side of the delegation, not from the child zone's apex (which has an
    /// SOA); for any other type it must not come from the parent side (NS without SOA).
    /// </remarks>
    private static DenialResult TypesProve(IReadOnlySet<int> types, DnsName owner, int type, string kind)
    {
        var typeName = RrType.Name(type);
        if (types.Contains(type))
        {
            return Fail(kind, $"the {kind} record for {owner} says it has {typeName} records, yet none were returned");
        }

        if (types.Contains(RrType.CNAME))
        {
            return Fail(kind, $"the {kind} record for {owner} says it is an alias (CNAME), which should have been returned");
        }

        if (type == RrType.DS)
        {
            if (types.Contains(RrType.SOA) && types.Contains(RrType.NS) && !types.Contains(RrType.DS))
            {
                return Fail(kind, $"the {kind} record for {owner} comes from the zone itself, not from its parent, so it can't prove there is no DS");
            }

            return types.Contains(RrType.NS)
                ? Ok(kind, $"{owner} is a delegation without DS records (an unsigned zone)") with { IsDelegation = true }
                : Ok(kind, $"{owner} has no DS records");
        }

        if (types.Contains(RrType.NS) && !types.Contains(RrType.SOA))
        {
            return Fail(kind, $"the {kind} record for {owner} is from the parent side of a delegation; the answer should come from the child zone");
        }

        return Ok(kind, $"{owner} exists but has no {typeName} records");
    }

    /// <summary>Builds a <see cref="DenialOutcome.Proven"/> result.</summary>
    private static DenialResult Ok(string kind, string reason, Nsec3ParamData? parameters = null) => new(DenialOutcome.Proven, reason, kind, parameters);

    /// <summary>Builds a <see cref="DenialOutcome.Bogus"/> result.</summary>
    private static DenialResult Fail(string kind, string reason, Nsec3ParamData? parameters = null) => new(DenialOutcome.Bogus, reason, kind, parameters);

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

    /// <summary>An NSEC record with its parsed data.</summary>
    /// <param name="Owner">The owner name of the record.</param>
    /// <param name="Data">The parsed record data.</param>
    private sealed record Nsec(DnsName Owner, NsecData Data)
    {
        /// <summary>Gets the types that the type bitmap lists at the owner name.</summary>
        public IReadOnlySet<int> Types => Data.Types;

        /// <summary>
        /// Returns whether the NSEC covers <paramref name="name"/>: owner &lt; name &lt; next in canonical order, where
        /// the last NSEC of the chain (next = apex) covers everything after its owner.
        /// </summary>
        /// <param name="name">The name to test.</param>
        /// <returns>True when the NSEC proves that <paramref name="name"/> doesn't exist.</returns>
        public bool Covers(DnsName name)
        {
            if (Owner.CompareTo(name) >= 0)
            {
                return false;
            }

            return name.CompareTo(Data.Next) < 0 || Data.Next.CompareTo(Owner) <= 0;
        }

        /// <summary>
        /// Returns whether this NSEC belongs to a delegation point above <paramref name="name"/> (NS without SOA), so
        /// it comes from the parent side and proves nothing about names below it.
        /// </summary>
        /// <param name="name">The name being proven.</param>
        /// <returns>True when the NSEC is at a delegation point above <paramref name="name"/>.</returns>
        public bool IsDelegationAbove(DnsName name) =>
            name.IsBelow(Owner) && Types.Contains(RrType.NS) && !Types.Contains(RrType.SOA);

        /// <summary>
        /// Returns whether this NSEC belongs to a DNAME above <paramref name="name"/>, which redirects every name below
        /// it.
        /// </summary>
        /// <param name="name">The name being proven.</param>
        /// <returns>True when the NSEC's owner has a DNAME and is above <paramref name="name"/>.</returns>
        public bool IsDnameAbove(DnsName name) => name.IsBelow(Owner) && Types.Contains(RrType.DNAME);
    }

    /// <summary>
    /// The usable NSEC3 records of a response (SHA-1, one set of parameters), with the hash decoded from each owner
    /// name and the hashes of the names looked up cached.
    /// </summary>
    private sealed class Nsec3Set
    {
        /// <summary>The NSEC3 records, each with the hash decoded from its owner name.</summary>
        private readonly List<(WireRecord Record, byte[] Hash, Nsec3Data Data)> _records;
        /// <summary>The NSEC3 hashes computed so far, by name.</summary>
        private readonly Dictionary<DnsName, byte[]> _hashes = [];
        private readonly DnsName _zone;
        /// <summary>The hash parameters that every record in the set uses.</summary>
        private readonly Nsec3ParamData _parameters;

        /// <summary>Initializes a new set from records that are already parsed and filtered.</summary>
        private Nsec3Set(List<(WireRecord, byte[], Nsec3Data)> records, DnsName zone, Nsec3ParamData parameters)
        {
            _records = records;
            _zone = zone;
            _parameters = parameters;
        }

        /// <summary>
        /// Builds the set from NSEC3 records: those that parse, use SHA-1 (hash algorithm 1), and have the same
        /// iterations and salt as the first such record.
        /// </summary>
        /// <param name="records">The NSEC3 records directly below the zone apex.</param>
        /// <param name="zone">The zone the records belong to.</param>
        /// <param name="problem">Why no set could be built, when the result is null.</param>
        /// <returns>
        /// The set, or null when the records are malformed, use an unknown hash algorithm, or use more than
        /// <see cref="MaxIterations"/> iterations.
        /// </returns>
        public static Nsec3Set? Create(List<WireRecord> records, DnsName zone, out string? problem)
        {
            problem = null;
            var parsed = records
                .Select(r => (Record: r, Data: TryParse(r.AsNsec3), Hash: Base32Hex.Decode(System.Text.Encoding.ASCII.GetString(r.Owner.Labels[0]))))
                .Where(r => r.Data is not null && r.Hash is not null)
                .ToList();
            var usable = parsed.Where(r => r.Data!.HashAlgorithm == 1).ToList();
            if (usable.Count == 0)
            {
                problem = parsed.Count == 0 ? "the NSEC3 records are malformed" : "the NSEC3 records use a hash algorithm validators don't know";
                return null;
            }

            var first = usable[0].Data!;
            if (first.Iterations > MaxIterations)
            {
                problem = $"the NSEC3 records use {first.Iterations.ToString(CultureInfo.InvariantCulture)} hash iterations, more than any validator computes";
                return null;
            }

            var same = usable.Where(r => r.Data!.Iterations == first.Iterations && r.Data.Salt.AsSpan().SequenceEqual(first.Salt)).ToList();
            return new Nsec3Set(same.Select(r => (r.Record, r.Hash!, r.Data!)).ToList(), zone, new Nsec3ParamData(1, 0, first.Iterations, first.Salt));
        }

        /// <summary>Returns the NSEC3 hash of <paramref name="name"/>, computed once per name.</summary>
        private byte[] Hash(DnsName name)
        {
            if (!_hashes.TryGetValue(name, out var hash))
            {
                _hashes[name] = hash = DnssecCrypto.Nsec3Hash(name, _parameters.Salt, _parameters.Iterations);
            }

            return hash;
        }

        /// <summary>
        /// Returns the NSEC3 record whose owner hash is the hash of <paramref name="name"/>, or null.
        /// </summary>
        private (WireRecord Record, byte[] Hash, Nsec3Data Data)? Match(DnsName name)
        {
            var hash = Hash(name);
            return _records.FirstOrDefault(r => r.Hash.AsSpan().SequenceEqual(hash)) is { Record: not null } match ? match : null;
        }

        /// <summary>
        /// Returns the NSEC3 record whose range covers the hash of <paramref name="name"/> (owner hash &lt; hash &lt;
        /// next hash, where the last record's range wraps around to the first), or null.
        /// </summary>
        private (WireRecord Record, byte[] Hash, Nsec3Data Data)? Cover(DnsName name)
        {
            var hash = Hash(name);
            foreach (var record in _records)
            {
                var afterOwner = hash.AsSpan().SequenceCompareTo(record.Hash) > 0;
                var beforeNext = hash.AsSpan().SequenceCompareTo(record.Data.NextHashed) < 0;
                var wraps = record.Data.NextHashed.AsSpan().SequenceCompareTo(record.Hash) <= 0;
                if (wraps ? afterOwner || beforeNext : afterOwner && beforeNext)
                {
                    return record;
                }
            }

            return null;
        }

        /// <summary>
        /// Finds the closest encloser proof for <paramref name="name"/> (RFC 5155 §8.3): the nearest ancestor with a
        /// matching NSEC3, and an NSEC3 that covers the next closer name.
        /// </summary>
        /// <returns>
        /// The closest encloser, the next closer name and the covering NSEC3's data; only the closest encloser when
        /// <paramref name="name"/> itself matches; or only the problem when there is no proof (the encloser is a
        /// delegation or has a DNAME, or nothing matches or covers).
        /// </returns>
        private (DnsName? Closest, DnsName? NextCloser, Nsec3Data? Cover, string? Problem) ClosestEncloser(DnsName name)
        {
            for (var candidate = name; candidate.IsAtOrBelow(_zone); candidate = candidate.Parent)
            {
                if (Match(candidate) is { } match)
                {
                    if (candidate == name)
                    {
                        return (candidate, null, null, null);
                    }

                    if (candidate != _zone && match.Data.Types.Contains(RrType.NS) && !match.Data.Types.Contains(RrType.SOA))
                    {
                        return (null, null, null, $"{candidate} is a delegation, so this zone's NSEC3 records can't prove anything about {name}");
                    }

                    if (match.Data.Types.Contains(RrType.DNAME))
                    {
                        return (null, null, null, $"{candidate} has a DNAME record, so {name} should have been answered through it");
                    }

                    var nextCloser = name.Ancestor(candidate.LabelCount + 1);
                    return Cover(nextCloser) is { } cover
                        ? (candidate, nextCloser, cover.Data, null)
                        : (null, null, null, $"no NSEC3 record proves that {nextCloser} doesn't exist (the closest existing name is {candidate})");
                }

                if (candidate == _zone)
                {
                    break;
                }
            }

            return (null, null, null, $"no NSEC3 record matches {name} or any name above it in {_zone}");
        }

        /// <summary>
        /// Checks an NXDOMAIN proof: the closest encloser proof for <paramref name="name"/>, and an NSEC3 that covers
        /// the wildcard at the closest encloser. An opt-out NSEC3 over the next closer name only proves it insecurely.
        /// </summary>
        /// <param name="name">The name the answer says doesn't exist.</param>
        /// <returns>What the records prove.</returns>
        public DenialResult NameError(DnsName name)
        {
            var (closest, _, cover, problem) = ClosestEncloser(name);
            if (problem is not null)
            {
                return Fail("NSEC3", problem, _parameters);
            }

            if (closest == name)
            {
                return Fail("NSEC3", $"an NSEC3 record shows that {name} exists, yet the answer says it doesn't", _parameters);
            }

            var wildcard = closest!.Prepend("*");
            if (Match(wildcard) is not null)
            {
                return Fail("NSEC3", $"the wildcard {wildcard} exists, so {name} should have been answered from it", _parameters);
            }

            if (Cover(wildcard) is null)
            {
                return Fail("NSEC3", $"no NSEC3 record proves that there is no wildcard {wildcard}", _parameters);
            }

            return cover!.OptOut
                ? new DenialResult(DenialOutcome.OptOut, $"{name} falls in an NSEC3 opt-out range, where unsigned delegations aren't listed", "NSEC3", _parameters)
                : Ok("NSEC3", $"{name} doesn't exist, and there is no wildcard {wildcard}", _parameters);
        }

        /// <summary>
        /// Checks a NODATA proof: an NSEC3 matching <paramref name="name"/> whose type bitmap lacks
        /// <paramref name="type"/>; for DS, an opt-out NSEC3 covering the next closer name (an unsigned delegation);
        /// otherwise an NSEC3 matching the wildcard at the closest encloser whose type bitmap lacks the type. With or
        /// without that wildcard, an opt-out NSEC3 over the next closer name only proves it insecurely (RFC 5155 §9.2): a
        /// name that only has unsigned delegations below it needs no NSEC3 of its own there (§7.1).
        /// </summary>
        /// <param name="name">The name queried.</param>
        /// <param name="type">The record type the answer says doesn't exist at <paramref name="name"/>.</param>
        /// <returns>What the records prove.</returns>
        public DenialResult NoData(DnsName name, int type)
        {
            if (Match(name) is { } match)
            {
                var proof = TypesProve(match.Data.Types, name, type, "NSEC3");
                return proof with { Parameters = _parameters };
            }

            var (closest, nextCloser, cover, problem) = ClosestEncloser(name);
            if (problem is not null)
            {
                return Fail("NSEC3", problem, _parameters);
            }

            if (type == RrType.DS && cover!.OptOut)
            {
                return new DenialResult(DenialOutcome.OptOut, $"{name} falls in an NSEC3 opt-out range: an unsigned delegation, not listed", "NSEC3", _parameters);
            }

            var wildcard = closest!.Prepend("*");
            if (Match(wildcard) is { } wildcardMatch)
            {
                var proof = TypesProve(wildcardMatch.Data.Types, wildcard, type, "NSEC3");
                if (proof.Outcome != DenialOutcome.Proven)
                {
                    return proof with { Parameters = _parameters };
                }

                if (!cover!.OptOut)
                {
                    return Ok("NSEC3", $"{name} only matches the wildcard {wildcard}, which has no {RrType.Name(type)} records", _parameters);
                }
            }

            if (cover!.OptOut)
            {
                return new DenialResult(DenialOutcome.OptOut, $"{nextCloser} falls in an NSEC3 opt-out range, where unsigned delegations and the names above them aren't listed", "NSEC3", _parameters);
            }

            return Fail("NSEC3", $"no NSEC3 record proves that {name} has no {RrType.Name(type)} records (the next closer name {nextCloser} is covered, but nothing matches {name} or {wildcard})", _parameters);
        }

        /// <summary>
        /// Checks that a wildcard expansion was right (RFC 5155 §8.8): an NSEC3 covers the next closer name. An opt-out
        /// NSEC3 over the next closer name only proves it insecurely (RFC 5155 §9.2).
        /// </summary>
        /// <param name="name">The owner name of the answer.</param>
        /// <param name="labels">The label count of the RRSIG over the answer, which locates the wildcard.</param>
        /// <returns>What the records prove.</returns>
        public DenialResult WildcardAnswer(DnsName name, int labels)
        {
            var nextCloser = name.Ancestor(labels + 1);
            if (Cover(nextCloser) is not { } cover)
            {
                return Fail("NSEC3", $"the answer for {name} was expanded from a wildcard, but no NSEC3 record proves that {nextCloser} doesn't exist", _parameters);
            }

            return cover.Data.OptOut
                ? new DenialResult(DenialOutcome.OptOut, $"{nextCloser} falls in an NSEC3 opt-out range, where unsigned delegations aren't listed", "NSEC3", _parameters)
                : Ok("NSEC3", $"{nextCloser} doesn't exist, so the wildcard answer is right", _parameters);
        }
    }
}
