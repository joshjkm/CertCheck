using CertCheck.Core.Analysis;

namespace CertCheck.Core.Dns.Dnssec;

/// <summary>The DNSSEC status of an answer or a zone (RFC 4033 §5).</summary>
public enum DnssecStatus
{
    /// <summary>A verified chain of signatures leads from a root trust anchor to the data.</summary>
    Secure,

    /// <summary>Proven unsigned: a zone on the way has no DS (or only DS records that validators can't use).</summary>
    Insecure,

    /// <summary>
    /// Signed (or meant to be), but something on the way fails: validating resolvers answer SERVFAIL.
    /// </summary>
    Bogus,

    /// <summary>The data couldn't be fetched or checked (no answer, signatures stripped, or a limit reached).</summary>
    Indeterminate,
}

/// <summary>A source of DNS answers for the DNSSEC checks.</summary>
public interface IDnssecSource
{
    /// <summary>Gets a description of the source for reports, e.g. "8.8.8.8 (resolver, checking disabled)".</summary>
    string Description { get; }

    /// <summary>
    /// Asks for the <paramref name="type"/> records of <paramref name="name"/>. Never throws for DNS or network
    /// failures; they are reported in the response.
    /// </summary>
    /// <param name="name">The name to ask about.</param>
    /// <param name="type">The record type to ask for.</param>
    /// <param name="cancellationToken">Cancels the query.</param>
    /// <returns>The response, or why none arrived.</returns>
    Task<WireResponse> QueryAsync(DnsName name, int type, CancellationToken cancellationToken);

    /// <summary>
    /// Asks as <see cref="QueryAsync(DnsName, int, CancellationToken)"/> does, for a check that is stopped after
    /// <paramref name="timeLeft"/>: a source that asks again when a query goes unanswered only does so when there is
    /// time for it.
    /// </summary>
    /// <param name="name">The name to ask about.</param>
    /// <param name="type">The record type to ask for.</param>
    /// <param name="timeLeft">How long the check may still take.</param>
    /// <param name="cancellationToken">Cancels the query.</param>
    /// <returns>The response, or why none arrived.</returns>
    Task<WireResponse> QueryAsync(DnsName name, int type, TimeSpan timeLeft, CancellationToken cancellationToken) =>
        QueryAsync(name, type, cancellationToken);
}

/// <summary>Bounds for one check, so a broken or huge DNS setup can't hold it up.</summary>
public sealed record DnssecLimits
{
    /// <summary>Gets the most queries one check may make.</summary>
    public int MaxQueries { get; init; } = 400;
    /// <summary>Gets the most zones one check may visit.</summary>
    public int MaxZones { get; init; } = 24;
    /// <summary>Gets the longest one check may take.</summary>
    public TimeSpan MaxDuration { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>
    /// Gets the time left under which a signature's expiry is a warning, since re-signing seems to have stopped.
    /// </summary>
    public TimeSpan SignatureWarning { get; init; } = TimeSpan.FromDays(3);
}

/// <summary>One RRSIG and what checking it gave.</summary>
/// <param name="Record">The RRSIG record.</param>
/// <param name="Data">The parsed RRSIG data.</param>
/// <param name="State">The outcome of checking the signature.</param>
/// <param name="Inception">The start of the signature's validity period.</param>
/// <param name="Expiration">The end of the signature's validity period.</param>
public sealed record SignatureInfo(WireRecord Record, RrsigData Data, SignatureState State, DateTimeOffset Inception, DateTimeOffset Expiration)
{
    /// <summary>Gets the mnemonic of the signature's algorithm.</summary>
    public string AlgorithmName => DnssecCrypto.AlgorithmName(Data.Algorithm);
}

/// <summary>One DS record at the parent and the DNSKEY it matches.</summary>
/// <param name="Record">The DS record (or the trust anchor, for the root).</param>
/// <param name="Data">The parsed DS data.</param>
/// <param name="MatchedKeyTag">The key tag of the DNSKEY whose digest matches, or null when none does.</param>
/// <param name="Supported">Whether validators can use it (its algorithm and digest type are supported).</param>
public sealed record DsInfo(WireRecord Record, DsData Data, int? MatchedKeyTag, bool Supported);

/// <summary>One DNSKEY of a zone.</summary>
/// <param name="Record">The DNSKEY record.</param>
/// <param name="Data">The parsed DNSKEY data.</param>
/// <param name="Bits">The key size in bits, or 0 when unknown.</param>
/// <param name="MatchedByDs">Whether a DS record at the parent matches it (a key-signing key in use).</param>
/// <param name="SignsKeySet">Whether it made a valid signature over the DNSKEY set.</param>
public sealed record KeyInfo(WireRecord Record, DnsKeyData Data, int Bits, bool MatchedByDs, bool SignsKeySet)
{
    /// <summary>Gets the key's role: "KSK" (SEP flag set), "ZSK", or "not a zone key".</summary>
    public string Role => !Data.IsZoneKey ? "not a zone key" : Data.IsSep ? "KSK" : "ZSK";
}

/// <summary>One zone on the path from the root to the data.</summary>
public sealed record ZoneLink
{
    /// <summary>Gets the zone's name.</summary>
    public required DnsName Zone { get; init; }
    /// <summary>Gets the zone's DNSSEC status.</summary>
    public required DnssecStatus Status { get; init; }

    /// <summary>Gets why the zone has this status, in one sentence.</summary>
    public required string Reason { get; init; }

    /// <summary>Gets the parent zone, or null for the root or when it isn't known.</summary>
    public DnsName? Parent { get; init; }
    /// <summary>Gets the zone's DS records at the parent (the trust anchors, for the root).</summary>
    public IReadOnlyList<DsInfo> Ds { get; init; } = [];
    /// <summary>Gets the signatures over the DS records, or over the parent's proof that there are none.</summary>
    public IReadOnlyList<SignatureInfo> DsSignatures { get; init; } = [];
    /// <summary>Gets the zone's DNSKEY records.</summary>
    public IReadOnlyList<KeyInfo> Keys { get; init; } = [];
    /// <summary>Gets the signatures over the zone's DNSKEY set.</summary>
    public IReadOnlyList<SignatureInfo> KeySignatures { get; init; } = [];
    /// <summary>Gets the zone's CDS records (looked up only for the zone that holds the name).</summary>
    public IReadOnlyList<WireRecord> Cds { get; init; } = [];
    /// <summary>Gets the zone's CDNSKEY records (looked up only for the zone that holds the name).</summary>
    public IReadOnlyList<WireRecord> Cdnskey { get; init; } = [];
    /// <summary>
    /// Gets the zone's NSEC3PARAM parameters, when it publishes them (looked up only for the zone that holds the name).
    /// </summary>
    public Nsec3ParamData? Nsec3 { get; init; }
    /// <summary>Gets the problems found with the zone.</summary>
    public IReadOnlyList<Finding> Findings { get; init; } = [];

    /// <summary>
    /// Gets the response code of the failed query, for a zone that couldn't be checked because a query for it (or for a
    /// zone above) failed; see <see cref="DnssecResult.FailedQueryRcode"/>.
    /// </summary>
    public int? FailedQueryRcode { get; init; }

    /// <summary>Gets the DNSKEY records that validate data in this zone (empty unless secure).</summary>
    internal IReadOnlyList<WireRecord> ValidKeys { get; init; } = [];
}

/// <summary>One RRset of the answer (a CNAME or DNAME on the way, or the data asked for).</summary>
/// <param name="Owner">The owner name of the RRset.</param>
/// <param name="Type">The record type of the RRset.</param>
/// <param name="Records">The records of the RRset.</param>
/// <param name="Signatures">The signatures over the RRset and what checking them gave.</param>
/// <param name="Zone">The zone that signed or holds the RRset, when known.</param>
/// <param name="Status">The RRset's DNSSEC status.</param>
/// <param name="Reason">Why the RRset has this status, in one sentence.</param>
public sealed record RrsetResult(DnsName Owner, int Type, IReadOnlyList<WireRecord> Records, IReadOnlyList<SignatureInfo> Signatures, DnsName? Zone,
    DnssecStatus Status, string Reason)
{
    /// <summary>Gets the problems found with the RRset.</summary>
    public IReadOnlyList<Finding> Findings { get; init; } = [];

    /// <summary>
    /// Gets the response code of the failed query, for an RRset that couldn't be checked; see
    /// <see cref="DnssecResult.FailedQueryRcode"/>.
    /// </summary>
    public int? FailedQueryRcode { get; init; }
}

/// <summary>A negative answer (NXDOMAIN or NODATA) and its proof.</summary>
/// <param name="Name">The name queried.</param>
/// <param name="Type">The record type queried.</param>
/// <param name="NameError">Whether the answer is NXDOMAIN (the name doesn't exist) rather than NODATA.</param>
/// <param name="Zone">The zone that gave the answer, when known.</param>
/// <param name="Records">The NSEC, NSEC3, SOA and RRSIG records of the authority section.</param>
/// <param name="Signatures">The signatures over the NSEC or NSEC3 records and what checking them gave.</param>
/// <param name="Proof">The result of checking the proof, or null when it wasn't checked.</param>
/// <param name="Status">The DNSSEC status of the negative answer.</param>
/// <param name="Reason">Why the negative answer has this status, in one sentence.</param>
public sealed record DenialInfo(DnsName Name, int Type, bool NameError, DnsName? Zone, IReadOnlyList<WireRecord> Records,
    IReadOnlyList<SignatureInfo> Signatures, DenialResult? Proof, DnssecStatus Status, string Reason)
{
    /// <summary>Gets the problems found with the negative answer.</summary>
    public IReadOnlyList<Finding> Findings { get; init; } = [];

    /// <summary>
    /// Gets the response code of the failed query, for a negative answer that couldn't be checked; see
    /// <see cref="DnssecResult.FailedQueryRcode"/>.
    /// </summary>
    public int? FailedQueryRcode { get; init; }
}

/// <summary>The DNSSEC check of one name and type.</summary>
public sealed record DnssecResult
{
    /// <summary>Gets the name checked.</summary>
    public required DnsName Name { get; init; }
    /// <summary>Gets the record type checked.</summary>
    public required int Type { get; init; }
    /// <summary>Gets the overall DNSSEC status.</summary>
    public required DnssecStatus Status { get; init; }
    /// <summary>Gets why the result has this status, in one sentence.</summary>
    public required string Reason { get; init; }

    /// <summary>Gets where the data came from (the resolver or the authoritative servers).</summary>
    public required string Source { get; init; }

    /// <summary>Gets the response code of the answer, or -1 without one.</summary>
    public int Rcode { get; init; } = -1;

    /// <summary>
    /// Gets, for a result that couldn't be checked because a query failed (the query for the name itself, or one for a
    /// zone on the way), that query's response code (e.g. 2 for SERVFAIL, 5 for REFUSED), or -1 when it got no answer.
    /// </summary>
    /// <remarks>
    /// Null when no query failed, e.g. for a result that is decided, for stripped signatures, or for a limit reached.
    /// </remarks>
    public int? FailedQueryRcode { get; init; }

    /// <summary>
    /// Gets a value indicating whether the resolver set the AD flag on the answer: its own validation claim, shown for
    /// information only. The query is sent with CD set, so a validating resolver may leave AD clear even for data it
    /// could validate (RFC 6840 §5.9); CertCheck's own validation decides the result.
    /// </summary>
    public bool ResolverAuthenticated { get; init; }

    /// <summary>Gets the zones visited, root first.</summary>
    public IReadOnlyList<ZoneLink> Chain { get; init; } = [];

    /// <summary>Gets the RRsets of the answer, in the order followed (CNAME and DNAME steps, then the data).</summary>
    public IReadOnlyList<RrsetResult> Answer { get; init; } = [];
    /// <summary>Gets the negative answer and its proof, when the name or the type doesn't exist.</summary>
    public DenialInfo? Denial { get; init; }

    /// <summary>Gets the check of each name server of the name's zone, when asked for.</summary>
    public ZoneServerReport? Servers { get; init; }

    /// <summary>Gets every finding, most important first.</summary>
    public IReadOnlyList<Finding> Findings { get; init; } = [];

    /// <summary>Gets the number of queries the check made.</summary>
    public int Queries { get; init; }

    /// <summary>Gets the highest severity among the findings (<c>Ok</c> when there are none).</summary>
    public Severity Severity => Findings.Select(f => f.Severity).DefaultIfEmpty(Severity.Ok).Max();

    /// <summary>
    /// Gets the zone that holds the name: the deepest zone of the chain that the name is at or below.
    /// </summary>
    public ZoneLink? NameZone => Chain.Where(z => Name.IsAtOrBelow(z.Zone)).MaxBy(z => z.Zone.LabelCount);
}

/// <summary>The root zone's trust anchors (IANA root-anchors.xml).</summary>
public static class TrustAnchors
{
    /// <summary>
    /// Gets the root trust anchors as DS records: KSK-2017 (key tag 20326, valid from 2017-02-02) and KSK-2024 (key tag
    /// 38696, valid from 2024-07-18).
    /// </summary>
    public static IReadOnlyList<WireRecord> Root { get; } =
    [
        Ds(20326, 8, 2, "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"),
        Ds(38696, 8, 2, "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"),
    ];

    /// <summary>Builds a DS record at the root, to use as a trust anchor.</summary>
    /// <param name="keyTag">The key tag of the root key.</param>
    /// <param name="algorithm">The algorithm of the root key.</param>
    /// <param name="digestType">The digest type.</param>
    /// <param name="digest">The digest, as hexadecimal text.</param>
    /// <returns>The DS record.</returns>
    public static WireRecord Ds(int keyTag, int algorithm, int digestType, string digest) =>
        new(DnsName.Root, RrType.DS, 1, 0, [(byte)(keyTag >> 8), (byte)keyTag, (byte)algorithm, (byte)digestType, .. Convert.FromHexString(digest)]);
}
