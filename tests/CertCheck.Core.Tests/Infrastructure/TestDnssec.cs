using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using CertCheck.Core.Dns.Dnssec;

namespace CertCheck.Core.Tests.Infrastructure;

/// <summary>
/// A DNSSEC signing key made with .NET's cryptography, independent of the OpenSSL code that verifies it.
/// </summary>
public sealed class TestKey
{
    private readonly AsymmetricAlgorithm _key;

    /// <summary>Initializes a new instance of the <see cref="TestKey"/> class.</summary>
    private TestKey(AsymmetricAlgorithm key, int algorithm, bool ksk, byte[] publicKey)
    {
        _key = key;
        Algorithm = algorithm;
        IsKsk = ksk;
        PublicKey = publicKey;
    }

    /// <summary>Gets the DNSSEC algorithm number, e.g. 13 for ECDSA P-256 with SHA-256.</summary>
    public int Algorithm { get; }
    /// <summary>
    /// Gets a value indicating whether this is a key-signing key, which signs the DNSKEY set and has a DS in the
    /// parent.
    /// </summary>
    public bool IsKsk { get; }
    /// <summary>Gets the public key in DNSKEY format (RFC 3110 for RSA, RFC 6605 for ECDSA).</summary>
    public byte[] PublicKey { get; }
    /// <summary>
    /// Gets or sets the DNSKEY flags: 257 for a KSK (zone key and SEP), 256 for a ZSK; 0x80 adds REVOKE (RFC 5011).
    /// </summary>
    public int Flags { get; set; }

    /// <summary>Creates an ECDSA P-256 key (algorithm 13).</summary>
    /// <param name="ksk">true for a key-signing key, false for a zone-signing key.</param>
    /// <returns>The key.</returns>
    public static TestKey Ecdsa(bool ksk)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = key.ExportParameters(false);
        return new TestKey(key, 13, ksk, [.. p.Q.X!, .. p.Q.Y!]) { Flags = ksk ? 257 : 256 };
    }

    /// <summary>Creates an RSA key.</summary>
    /// <param name="ksk">true for a key-signing key, false for a zone-signing key.</param>
    /// <param name="algorithm">The algorithm: 8 for RSA/SHA-256, 5 for RSA/SHA-1.</param>
    /// <param name="bits">The modulus size in bits.</param>
    /// <returns>The key.</returns>
    public static TestKey Rsa(bool ksk, int algorithm = 8, int bits = 2048)
    {
        var key = RSA.Create(bits);
        var p = key.ExportParameters(false);
        return new TestKey(key, algorithm, ksk, [(byte)p.Exponent!.Length, .. p.Exponent, .. p.Modulus!]) { Flags = ksk ? 257 : 256 };
    }

    /// <summary>Gets the DNSKEY record data: flags, protocol 3, algorithm and public key.</summary>
    public byte[] Rdata => [(byte)(Flags >> 8), (byte)Flags, 3, (byte)Algorithm, .. PublicKey];

    /// <summary>Gets the key tag (RFC 4034 Appendix B).</summary>
    public int KeyTag => DnssecCrypto.KeyTag(Rdata);

    /// <summary>Returns the key's DNSKEY record at <paramref name="owner"/>.</summary>
    /// <param name="owner">The zone apex.</param>
    /// <param name="ttl">The TTL in seconds.</param>
    /// <returns>The record.</returns>
    public WireRecord Dnskey(DnsName owner, uint ttl = 3600) => new(owner, RrType.DNSKEY, 1, ttl, Rdata);

    /// <summary>Returns a DS record for the key at <paramref name="owner"/>, with a TTL of 3600.</summary>
    /// <param name="owner">The zone apex.</param>
    /// <param name="digestType">The digest type: 1 for SHA-1, 2 for SHA-256 or 4 for SHA-384.</param>
    /// <returns>The record.</returns>
    public WireRecord Ds(DnsName owner, int digestType = 2) =>
        new(owner, RrType.DS, 1, 3600, [(byte)(KeyTag >> 8), (byte)KeyTag, (byte)Algorithm, (byte)digestType, .. DnssecCrypto.DsDigest(digestType, owner, Rdata)!]);

    /// <summary>
    /// Signs <paramref name="data"/> as the key's algorithm requires: ECDSA with r and s in fixed-size fields
    /// (RFC 6605), RSA with PKCS #1 v1.5 padding and SHA-256, or SHA-1 for algorithm 5.
    /// </summary>
    /// <param name="data">The data to sign.</param>
    /// <returns>The signature.</returns>
    public byte[] Sign(byte[] data) => _key switch
    {
        ECDsa ec => ec.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
        RSA rsa => rsa.SignData(data, Algorithm == 5 ? HashAlgorithmName.SHA1 : HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
        _ => throw new NotSupportedException(),
    };
}

/// <summary>How a test zone proves non-existence.</summary>
public enum TestDenialKind
{
    /// <summary>NSEC records (RFC 4034).</summary>
    Nsec,
    /// <summary>NSEC3 records, with hashed names (RFC 5155).</summary>
    Nsec3,
}

/// <summary>
/// A zone for the DNSSEC tests: records, keys and how it is signed. <see cref="TestDnssecNetwork.SignAll"/> signs it
/// (children first, so their DS can be published), and tests can then break what they need in <see cref="Signed"/>.
/// </summary>
public sealed class TestSignedZone
{
    /// <summary>
    /// Initializes a new instance of the <see cref="TestSignedZone"/> class with an SOA record and an NS record for ns1
    /// in the zone (ns1.root-servers.test for the root).
    /// </summary>
    /// <param name="apex">The zone's name; <c>.</c> for the root.</param>
    /// <param name="keys">The signing keys; none for an unsigned zone.</param>
    public TestSignedZone(string apex, params TestKey[] keys)
    {
        Apex = DnsName.Parse(apex);
        Keys = [.. keys];
        Add($"@ 3600 IN SOA ns1.{(Apex.IsRoot ? "root-servers.test." : Apex.ToFqdn())} hostmaster.{(Apex.IsRoot ? "root-servers.test." : Apex.ToFqdn())} 2026112501 7200 3600 1209600 300");
        Add($"@ 3600 IN NS ns1.{(Apex.IsRoot ? "root-servers.test." : Apex.ToFqdn())}");
    }

    /// <summary>Gets the zone's apex name.</summary>
    public DnsName Apex { get; }
    /// <summary>Gets the zone's keys; without any, the zone is unsigned.</summary>
    public List<TestKey> Keys { get; }
    /// <summary>Gets the zone's records before signing.</summary>
    public List<WireRecord> Data { get; } = [];
    /// <summary>Gets or sets how the zone proves non-existence.</summary>
    public TestDenialKind Denial { get; set; } = TestDenialKind.Nsec;
    /// <summary>Gets or sets the number of extra NSEC3 hash iterations.</summary>
    public int Iterations { get; set; }
    /// <summary>Gets or sets the NSEC3 salt.</summary>
    public byte[] Salt { get; set; } = [];
    /// <summary>
    /// Gets or sets a value indicating whether the NSEC3 chain uses opt-out, leaving out unsigned delegations.
    /// </summary>
    public bool OptOut { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the parent publishes the DS of this zone's KSKs; false makes a signed
    /// zone without DS (an island of security).
    /// </summary>
    public bool PublishDs { get; set; } = true;

    /// <summary>Gets more DS records to publish for this zone in the parent (e.g. a stale one).</summary>
    public List<WireRecord> ExtraDs { get; } = [];

    /// <summary>Gets or sets the DS digest types to publish for each KSK.</summary>
    public int[] DsDigestTypes { get; set; } = [2];

    /// <summary>Gets or sets the signature inception time.</summary>
    public DateTimeOffset Inception { get; set; } = new(2026, 11, 1, 0, 0, 0, TimeSpan.Zero);
    /// <summary>
    /// Gets or sets the signature expiration time, far enough ahead that tests validating at the real current time keep
    /// working for years.
    /// </summary>
    public DateTimeOffset Expiration { get; set; } = new(2036, 12, 31, 0, 0, 0, TimeSpan.Zero);

    /// <summary>
    /// Gets the zone's records after signing: data, DNSKEY, the children's DS, RRSIG, and NSEC or NSEC3.
    /// </summary>
    public List<WireRecord> Signed { get; private set; } = [];

    /// <summary>Gets a value indicating whether the zone has keys, and so is signed.</summary>
    public bool IsSigned => Keys.Count > 0;

    /// <summary>Adds records in zone-file syntax; names are relative to the apex unless they end with a dot.</summary>
    /// <param name="text">One or more records.</param>
    /// <returns>This zone, so calls can be chained.</returns>
    public TestSignedZone Add(string text)
    {
        Data.AddRange(ZoneText.Parse(text, Apex.IsRoot ? "." : Apex.ToFqdn()));
        return this;
    }

    /// <summary>Gets the names of the child zones delegated with NS records.</summary>
    public IEnumerable<DnsName> Delegations => Data.Where(r => r.Type == RrType.NS && r.Owner != Apex).Select(r => r.Owner).Distinct();

    /// <summary>Gets the children's DS records the zone was last signed with.</summary>
    public List<WireRecord> ChildDs { get; private set; } = [];

    /// <summary>Gets the names of the zone's own name servers (the NS records at the apex).</summary>
    public IEnumerable<DnsName> NameServers => Data.Where(r => r.Type == RrType.NS && r.Owner == Apex).Select(r => r.AsName()).Distinct();

    /// <summary>
    /// Creates a copy with the same records, keys, signing settings and DS settings, e.g. to serve an old or different
    /// version from one server.
    /// </summary>
    /// <returns>The copy, signed as this zone was last signed.</returns>
    public TestSignedZone Clone()
    {
        var copy = new TestSignedZone(Apex.IsRoot ? "." : Apex.ToString())
        {
            Denial = Denial, Iterations = Iterations, Salt = Salt, OptOut = OptOut, Inception = Inception, Expiration = Expiration,
            PublishDs = PublishDs, DsDigestTypes = [.. DsDigestTypes],
        };
        copy.Keys.AddRange(Keys);
        copy.ExtraDs.AddRange(ExtraDs);
        copy.Data.Clear();
        copy.Data.AddRange(Data);
        copy.ChildDs = ChildDs.ToList();
        copy.Signed = Signed.ToList();
        return copy;
    }

    /// <summary>Replaces the SOA serial; sign the zone again afterwards.</summary>
    /// <param name="serial">The new serial.</param>
    public void SetSerial(uint serial)
    {
        var index = Data.FindIndex(r => r.Type == RrType.SOA && r.Owner == Apex);
        var soa = Data[index].AsSoa();
        Data[index] = ZoneText.Parse($"{Apex.ToFqdn()} 3600 IN SOA {soa.PrimaryServer.ToFqdn()} {soa.Responsible.ToFqdn()} {serial} 7200 3600 1209600 300")[0];
    }

    /// <summary>
    /// Signs the zone into <see cref="Signed"/>: the data, the DNSKEY set, the NSEC or NSEC3 chain and the RRSIGs. An
    /// unsigned zone just gets its data and the children's DS.
    /// </summary>
    /// <param name="childDs">The DS records of its children to publish.</param>
    public void Sign(IEnumerable<WireRecord> childDs)
    {
        ChildDs = childDs.ToList();
        var records = Data.ToList();
        records.AddRange(ChildDs);
        if (!IsSigned)
        {
            Signed = records;
            return;
        }

        records.AddRange(Keys.Select(k => k.Dnskey(Apex)));
        var cuts = Delegations.ToHashSet();
        bool BelowCut(DnsName name) => cuts.Any(c => name.IsBelow(c));
        if (Denial == TestDenialKind.Nsec3)
        {
            records.Add(new WireRecord(Apex, RrType.NSEC3PARAM, 1, 0, [1, 0, (byte)(Iterations >> 8), (byte)Iterations, (byte)Salt.Length, .. Salt]));
        }

        var authoritative = records.Where(r => !BelowCut(r.Owner)).ToList();
        records.AddRange(Denial == TestDenialKind.Nsec ? NsecChain(authoritative) : Nsec3Chain(authoritative, cuts));

        var signatures = new List<WireRecord>();
        foreach (var rrset in records.Where(r => !BelowCut(r.Owner)).GroupBy(r => (r.Owner, r.Type)))
        {
            if (rrset.Key.Type == RrType.NS && cuts.Contains(rrset.Key.Owner))
            {
                continue; // Delegation NS records aren't signed (RFC 4035 §2.2).
            }

            // KSKs sign the DNSKEY set and ZSKs everything else; without a key of that kind, the first key signs.
            var signers = rrset.Key.Type == RrType.DNSKEY ? Keys.Where(k => k.IsKsk).DefaultIfEmpty(Keys[0]) : Keys.Where(k => !k.IsKsk).DefaultIfEmpty(Keys[0]);
            foreach (var key in signers.Distinct())
            {
                signatures.Add(SignRrset(rrset.ToList(), key));
            }
        }

        Signed = [.. records, .. signatures];
    }

    /// <summary>Creates this zone's RRSIG over <paramref name="rrset"/>, made with <paramref name="key"/>.</summary>
    /// <param name="rrset">The records of one RRset.</param>
    /// <param name="key">The signing key.</param>
    /// <param name="inception">The signature inception time (default <see cref="Inception"/>).</param>
    /// <param name="expiration">The signature expiration time (default <see cref="Expiration"/>).</param>
    /// <returns>The RRSIG record.</returns>
    public WireRecord SignRrset(List<WireRecord> rrset, TestKey key, DateTimeOffset? inception = null, DateTimeOffset? expiration = null)
    {
        var owner = rrset[0].Owner;
        // The Labels field doesn't count a leading wildcard label (RFC 4034 §3.1.3).
        var labels = owner.LabelCount - (owner.IsWildcard ? 1 : 0);
        var prefix = new List<byte>();
        prefix.AddRange([(byte)(rrset[0].Type >> 8), (byte)rrset[0].Type, (byte)key.Algorithm, (byte)labels]);
        prefix.AddRange(U32(rrset[0].Ttl));
        prefix.AddRange(U32(SerialTime.FromDate(expiration ?? Expiration)));
        prefix.AddRange(U32(SerialTime.FromDate(inception ?? Inception)));
        prefix.AddRange([(byte)(key.KeyTag >> 8), (byte)key.KeyTag]);
        prefix.AddRange(Apex.ToCanonicalWire());
        var unsigned = RrsigData.Parse([.. prefix]);
        var signature = key.Sign(RrsigCheck.SignedData(unsigned, rrset));
        return new WireRecord(owner, RrType.RRSIG, 1, rrset[0].Ttl, [.. prefix, .. signature]);
    }

    /// <summary>Builds the NSEC chain over the owner names of <paramref name="records"/>, in canonical order.</summary>
    /// <param name="records">The zone's authoritative records and delegation points, without glue.</param>
    private static List<WireRecord> NsecChain(List<WireRecord> records)
    {
        var names = records.Select(r => r.Owner).Distinct().Order().ToList();
        var chain = new List<WireRecord>();
        for (var i = 0; i < names.Count; i++)
        {
            var name = names[i];
            var next = names[(i + 1) % names.Count];
            var types = records.Where(r => r.Owner == name).Select(r => r.Type).ToHashSet();
            types.Add(RrType.NSEC);
            types.Add(RrType.RRSIG);
            chain.Add(new WireRecord(name, RrType.NSEC, 1, 300, [.. next.ToWire(), .. TypeBitmap.Encode(types)]));
        }

        return chain;
    }

    /// <summary>
    /// Builds the NSEC3 chain over the hashed owner names of <paramref name="records"/> and their empty non-terminals;
    /// with opt-out, unsigned delegations are left out.
    /// </summary>
    private List<WireRecord> Nsec3Chain(List<WireRecord> records, HashSet<DnsName> cuts)
    {
        var owners = records.Select(r => r.Owner).Distinct().ToList();
        var names = new HashSet<DnsName>();
        foreach (var owner in owners)
        {
            var isUnsignedCut = cuts.Contains(owner) && !records.Any(r => r.Owner == owner && r.Type == RrType.DS);
            if (OptOut && isUnsignedCut)
            {
                continue;
            }

            for (var name = owner; name.IsAtOrBelow(Apex); name = name.Parent)
            {
                names.Add(name);
                if (name == Apex)
                {
                    break;
                }
            }
        }

        var hashed = names.Select(n => (Name: n, Hash: DnssecCrypto.Nsec3Hash(n, Salt, Iterations)))
            .OrderBy(h => h.Hash, ByteComparer.Instance).ToList();
        var chain = new List<WireRecord>();
        for (var i = 0; i < hashed.Count; i++)
        {
            var (name, hash) = hashed[i];
            var next = hashed[(i + 1) % hashed.Count].Hash;
            var types = records.Where(r => r.Owner == name).Select(r => r.Type).ToHashSet();
            // Empty non-terminals and unsigned delegations have no RRSIG records.
            var signedHere = types.Count > 0 && !(cuts.Contains(name) && !types.Contains(RrType.DS));
            if (signedHere)
            {
                types.Add(RrType.RRSIG);
            }

            var owner = Apex.Prepend(System.Text.Encoding.ASCII.GetBytes(Base32Hex.Encode(hash)));
            chain.Add(new WireRecord(owner, RrType.NSEC3, 1, 300,
                [1, (byte)(OptOut ? 1 : 0), (byte)(Iterations >> 8), (byte)Iterations, (byte)Salt.Length, .. Salt, (byte)next.Length, .. next, .. TypeBitmap.Encode(types)]));
        }

        return chain;
    }

    /// <summary>Encodes a 32-bit value in network byte order.</summary>
    private static byte[] U32(uint value)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return bytes;
    }

    /// <summary>Orders byte arrays lexicographically, the order of NSEC3 hashes.</summary>
    private sealed class ByteComparer : IComparer<byte[]>
    {
        /// <summary>The shared instance.</summary>
        public static readonly ByteComparer Instance = new();

        /// <inheritdoc />
        public int Compare(byte[]? x, byte[]? y) => x!.AsSpan().SequenceCompareTo(y);
    }
}

/// <summary>
/// Signed test zones answered like a recursive resolver queried with DO and CD: CNAMEs are chased across zones,
/// wildcards expanded, negative answers carry SOA and NSEC or NSEC3 proofs, and DS queries are answered by the parent.
/// Used as the validator's <see cref="IDnssecSource"/> directly, or behind a <see cref="TestDnsServer"/>.
/// </summary>
public sealed class TestDnssecNetwork : IDnssecSource
{
    /// <summary>The address reported as the server that answered.</summary>
    private static readonly IPEndPoint Server = new(IPAddress.Loopback, 53);

    /// <summary>Gets the zones, in the order they were added.</summary>
    public List<TestSignedZone> Zones { get; } = [];

    /// <summary>
    /// Gets or sets a value indicating whether answers leave out RRSIG, NSEC and NSEC3 records (unless queried for),
    /// like a resolver that ignores DO.
    /// </summary>
    public bool StripSignatures { get; set; }

    /// <summary>Gets the response codes to answer with for some names, whatever the type.</summary>
    public Dictionary<DnsName, int> Failures { get; } = [];

    /// <summary>Gets the queries that get no response, like a lost packet or a resolver that times out.</summary>
    public HashSet<(DnsName Name, int Type)> Silent { get; } = [];

    /// <summary>Gets or sets a function that changes each response before it is returned.</summary>
    public Func<DnsMessage, DnsMessage>? Tamper { get; set; }

    /// <summary>Gets the queries asked through <see cref="QueryAsync"/>, in order.</summary>
    public List<(DnsName Name, int Type)> Queries { get; } = [];

    /// <inheritdoc />
    public string Description => "test resolver";

    /// <summary>Gets the trust anchors: the DS records of the root zone's KSKs.</summary>
    public List<WireRecord> Anchors => Zone(".").Keys.Where(k => k.IsKsk).Select(k => k.Ds(DnsName.Root)).ToList();

    /// <summary>Returns the zone with the apex <paramref name="apex"/>.</summary>
    /// <param name="apex">The zone's name; <c>.</c> for the root.</param>
    /// <returns>The zone.</returns>
    public TestSignedZone Zone(string apex) => Zones.Single(z => z.Apex == DnsName.Parse(apex));

    /// <summary>
    /// Creates a network of a signed root, test and example.test (an ECDSA KSK and ZSK each) with their delegations;
    /// example.test has www (A and AAAA), an MX and mail.
    /// </summary>
    /// <param name="denial">How the zones prove non-existence.</param>
    /// <returns>The network, not signed yet.</returns>
    public static TestDnssecNetwork Standard(TestDenialKind denial = TestDenialKind.Nsec)
    {
        var network = new TestDnssecNetwork();
        network.Add(new TestSignedZone(".", TestKey.Ecdsa(true), TestKey.Ecdsa(false)) { Denial = denial });
        network.Add(new TestSignedZone("test", TestKey.Ecdsa(true), TestKey.Ecdsa(false)) { Denial = denial });
        network.Add(new TestSignedZone("example.test", TestKey.Ecdsa(true), TestKey.Ecdsa(false)) { Denial = denial })
            .Add("www 300 IN A 192.0.2.10")
            .Add("www 300 IN AAAA 2001:db8::10")
            .Add("@ 300 IN MX 10 mail.example.test.")
            .Add("mail 300 IN A 192.0.2.25");
        return network;
    }

    /// <summary>Adds a zone, and its delegation (NS) to the nearest parent zone.</summary>
    /// <param name="zone">The zone to add.</param>
    /// <returns>The zone, so records can be added to it.</returns>
    public TestSignedZone Add(TestSignedZone zone)
    {
        if (!zone.Apex.IsRoot && Zones.Where(z => zone.Apex.IsBelow(z.Apex)).MaxBy(z => z.Apex.LabelCount) is { } parent)
        {
            foreach (var name in zone.NameServers.ToList())
            {
                parent.Add($"{zone.Apex.ToFqdn()} 3600 IN NS {name.ToFqdn()}");
            }
        }

        Zones.Add(zone);
        return zone;
    }

    /// <summary>Signs every zone, deepest first, publishing each signed child's DS in its parent.</summary>
    /// <returns>This network, so calls can be chained.</returns>
    public TestDnssecNetwork SignAll()
    {
        foreach (var zone in Zones.OrderByDescending(z => z.Apex.LabelCount))
        {
            var childDs = Zones.Where(c => c.Apex.IsBelow(zone.Apex) && ParentOf(c) == zone)
                .SelectMany(c => (c.IsSigned && c.PublishDs
                        ? c.Keys.Where(k => k.IsKsk).DefaultIfEmpty(c.Keys[0]).SelectMany(k => c.DsDigestTypes.Select(t => k.Ds(c.Apex, t)))
                        : []).Concat(c.ExtraDs))
                .ToList();
            zone.Sign(childDs);
        }

        return this;
    }

    /// <summary>Returns the zone that <paramref name="zone"/> is delegated from, or null for the root.</summary>
    private TestSignedZone? ParentOf(TestSignedZone zone) =>
        Zones.Where(z => zone.Apex.IsBelow(z.Apex)).MaxBy(z => z.Apex.LabelCount);

    /// <summary>
    /// Records the query and answers it with <see cref="Answer"/>; a <see cref="Silent"/> query gets a timed-out
    /// response.
    /// </summary>
    /// <param name="name">The queried name.</param>
    /// <param name="type">The queried type.</param>
    /// <param name="cancellationToken">Cancels the query.</param>
    /// <returns>The response.</returns>
    public Task<WireResponse> QueryAsync(DnsName name, int type, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (Queries)
        {
            Queries.Add((name, type));
        }

        var message = Answer(name, type, recursion: true);
        return Task.FromResult(message is null
            ? new WireResponse(new WireQuery(name, type), Server, null, false, TimeSpan.Zero, "No response from 127.0.0.1 within 4 s") { TimedOut = true }
            : new WireResponse(new WireQuery(name, type), Server, message, false, TimeSpan.Zero, null));
    }

    /// <summary>
    /// Builds the response a recursive resolver queried with DO and CD would give, also for a
    /// <see cref="TestDnsServer"/> handler.
    /// </summary>
    /// <param name="name">The queried name.</param>
    /// <param name="type">The queried type.</param>
    /// <param name="recursion">The RD flag to echo.</param>
    /// <param name="id">The message ID to echo.</param>
    /// <returns>The response, or null for a <see cref="Silent"/> query.</returns>
    public DnsMessage? Answer(DnsName name, int type, bool recursion, int id = 0)
    {
        if (Silent.Contains((name, type)))
        {
            return null;
        }

        DnsMessage message;
        if (Failures.TryGetValue(name, out var rcode))
        {
            message = Message(name, type, rcode, [], [], recursion, id);
        }
        else
        {
            var answer = new List<WireRecord>();
            var (code, authority) = Resolve(name, type, answer, 0);
            message = Message(name, type, code, answer, authority, recursion, id);
        }

        if (StripSignatures)
        {
            bool Keep(WireRecord r) => r.Type is not (RrType.RRSIG or RrType.NSEC or RrType.NSEC3) || r.Type == type;
            message = new DnsMessage
            {
                Id = message.Id, IsResponse = true, RecursionDesired = message.RecursionDesired, RecursionAvailable = true, Rcode = message.Rcode,
                QuestionName = message.QuestionName, QuestionType = message.QuestionType, Answer = message.Answer.Where(Keep).ToList(),
                Authority = message.Authority.Where(Keep).ToList(), HasEdns = true,
            };
        }

        return Tamper is null ? message : Tamper(message);
    }

    /// <summary>Builds a resolver response with RA, CD and DO set.</summary>
    private static DnsMessage Message(DnsName name, int type, int rcode, List<WireRecord> answer, List<WireRecord> authority, bool recursion, int id) => new()
    {
        Id = id,
        IsResponse = true,
        RecursionDesired = recursion,
        RecursionAvailable = true,
        CheckingDisabled = true,
        Rcode = rcode,
        QuestionName = name,
        QuestionType = type,
        Answer = answer,
        Authority = authority,
        HasEdns = true,
        DnssecOk = true,
    };

    /// <summary>
    /// Gets the test addresses of the name servers, by name, for the glue in referrals in authoritative mode.
    /// </summary>
    public Dictionary<DnsName, IPAddress> ServerAddresses { get; } = [];

    /// <summary>
    /// Builds the answer of <paramref name="zone"/>'s own name server (RD off): authoritative data with AA, or a
    /// referral (NS, DS or its proof, and glue) for names in a delegated child zone.
    /// </summary>
    /// <param name="zone">The zone the name server serves.</param>
    /// <param name="name">The queried name.</param>
    /// <param name="type">The queried type.</param>
    /// <param name="id">The message ID to echo.</param>
    /// <returns>The response.</returns>
    public DnsMessage AnswerAuthoritative(TestSignedZone zone, DnsName name, int type, int id)
    {
        var cut = zone.Delegations.Where(c => name.IsAtOrBelow(c) && !(type == RrType.DS && name == c)).MaxBy(c => c.LabelCount);
        if (cut is not null)
        {
            var authority = zone.Signed.Where(r => r.Owner == cut && r.Type == RrType.NS).ToList();
            var ds = zone.Signed.Where(r => r.Owner == cut && (r.Type == RrType.DS || (r.Type == RrType.RRSIG && r.AsRrsig().TypeCovered == RrType.DS))).ToList();
            authority.AddRange(ds.Count > 0 ? ds : zone.IsSigned ? Proof(zone, cut, RrType.DS, nodata: true) : []);
            var glue = authority.Where(r => r.Type == RrType.NS).Select(r => r.AsName()).Distinct()
                .Where(ServerAddresses.ContainsKey)
                .Select(n => new WireRecord(n, RrType.A, 1, 3600, ServerAddresses[n].GetAddressBytes())).ToList();
            return new DnsMessage
            {
                Id = id, IsResponse = true, QuestionName = name, QuestionType = type, Authority = authority, Additional = glue, HasEdns = true, DnssecOk = true,
            };
        }

        var answer = new List<WireRecord>();
        var (rcode, auth) = Resolve(name, type, answer, 0, zone);
        return new DnsMessage
        {
            Id = id, IsResponse = true, Authoritative = true, Rcode = rcode, QuestionName = name, QuestionType = type, Answer = answer, Authority = auth,
            HasEdns = true, DnssecOk = true,
        };
    }

    /// <summary>
    /// Resolves a query in the closest enclosing zone, or only in <paramref name="only"/>, adding the data, CNAMEs
    /// (followed into other zones unless <paramref name="only"/> is set) and wildcard expansions to
    /// <paramref name="answer"/>. Returns the response code and the authority section, with any proof of non-existence.
    /// </summary>
    private (int Rcode, List<WireRecord> Authority) Resolve(DnsName name, int type, List<WireRecord> answer, int depth, TestSignedZone? only = null)
    {
        // A DS query for a zone's apex is answered by the parent zone.
        var zone = only ?? Zones.Where(z => name.IsAtOrBelow(z.Apex) && !(type == RrType.DS && name == z.Apex && !z.Apex.IsRoot))
            .MaxBy(z => z.Apex.LabelCount);
        if (zone is null || depth > 8)
        {
            return (2, []);
        }

        var records = zone.Signed;
        List<WireRecord> At(DnsName owner, int t) => records.Where(r => r.Owner == owner && r.Type == t).ToList();
        List<WireRecord> Sigs(DnsName owner, int t) => records.Where(r => r.Owner == owner && r.Type == RrType.RRSIG && r.AsRrsig().TypeCovered == t).ToList();
        var data = records.Where(r => r.Type is not (RrType.RRSIG or RrType.NSEC or RrType.NSEC3)).ToList();
        bool Exists(DnsName n) => data.Any(r => r.Owner.IsAtOrBelow(n) && r.Owner.IsAtOrBelow(zone.Apex));
        List<WireRecord> Soa() => [.. At(zone.Apex, RrType.SOA), .. Sigs(zone.Apex, RrType.SOA)];

        if (data.Any(r => r.Owner == name))
        {
            var rrset = At(name, type);
            if (rrset.Count > 0)
            {
                answer.AddRange(rrset);
                answer.AddRange(Sigs(name, type));
                return (0, []);
            }

            var cname = At(name, RrType.CNAME);
            if (cname.Count > 0 && type != RrType.CNAME)
            {
                answer.AddRange(cname);
                answer.AddRange(Sigs(name, RrType.CNAME));
                return only is null ? Resolve(cname[0].AsName(), type, answer, depth + 1) : (0, []);
            }

            return (0, [.. Soa(), .. Proof(zone, name, type, nodata: true)]);
        }

        if (Exists(name))
        {
            return (0, [.. Soa(), .. Proof(zone, name, type, nodata: true)]);
        }

        var closest = name.Parent;
        while (!Exists(closest) && closest != zone.Apex)
        {
            closest = closest.Parent;
        }

        var wildcard = closest.Prepend("*");
        var wildcardData = At(wildcard, type);
        if (wildcardData.Count > 0)
        {
            answer.AddRange(wildcardData.Select(r => new WireRecord(name, r.Type, r.Class, r.Ttl, r.Rdata)));
            answer.AddRange(Sigs(wildcard, type).Select(r => new WireRecord(name, r.Type, r.Class, r.Ttl, r.Rdata)));
            return (0, Proof(zone, name, type, nodata: false, wildcardAnswer: wildcard));
        }

        var wildcardCname = At(wildcard, RrType.CNAME);
        if (wildcardCname.Count > 0 && type != RrType.CNAME)
        {
            answer.AddRange(wildcardCname.Select(r => new WireRecord(name, r.Type, r.Class, r.Ttl, r.Rdata)));
            answer.AddRange(Sigs(wildcard, RrType.CNAME).Select(r => new WireRecord(name, r.Type, r.Class, r.Ttl, r.Rdata)));
            var proof = Proof(zone, name, RrType.CNAME, nodata: false, wildcardAnswer: wildcard);
            if (only is not null)
            {
                return (0, proof);
            }

            var (code, authority) = Resolve(wildcardCname[0].AsName(), type, answer, depth + 1);
            return (code, [.. proof, .. authority]);
        }

        if (data.Any(r => r.Owner == wildcard))
        {
            return (0, [.. Soa(), .. Proof(zone, name, type, nodata: true, wildcardNoData: wildcard)]);
        }

        return (3, [.. Soa(), .. Proof(zone, name, type, nodata: false)]);
    }

    /// <summary>
    /// Returns the NSEC or NSEC3 records, with their RRSIGs, that prove a negative answer or a wildcard expansion.
    /// </summary>
    private static List<WireRecord> Proof(TestSignedZone zone, DnsName name, int type, bool nodata, DnsName? wildcardAnswer = null, DnsName? wildcardNoData = null)
    {
        var records = zone.Signed;
        var picked = new List<WireRecord>();
        if (zone.Denial == TestDenialKind.Nsec)
        {
            var chain = records.Where(r => r.Type == RrType.NSEC).ToList();
            WireRecord? Match(DnsName n) => chain.FirstOrDefault(r => r.Owner == n);
            WireRecord? Cover(DnsName n) => chain.FirstOrDefault(r =>
                r.Owner.CompareTo(n) < 0 && (n.CompareTo(r.AsNsec().Next) < 0 || r.AsNsec().Next.CompareTo(r.Owner) <= 0));
            if (nodata && wildcardNoData is null)
            {
                picked.Add(Match(name) ?? Cover(name)!);
            }
            else
            {
                picked.Add(Cover(name)!);
                var closest = wildcardAnswer?.Parent ?? wildcardNoData?.Parent ?? ClosestExisting(records, zone.Apex, name);
                var wildcard = closest.Prepend("*");
                if (wildcardAnswer is null)
                {
                    picked.Add((wildcardNoData is not null ? Match(wildcard) : Cover(wildcard))!);
                }
            }
        }
        else
        {
            var chain = records.Where(r => r.Type == RrType.NSEC3).ToList();
            byte[] Hash(DnsName n) => DnssecCrypto.Nsec3Hash(n, zone.Salt, zone.Iterations);
            byte[] OwnerHash(WireRecord r) => Base32Hex.Decode(System.Text.Encoding.ASCII.GetString(r.Owner.Labels[0]))!;
            WireRecord? Match(DnsName n) => chain.FirstOrDefault(r => OwnerHash(r).AsSpan().SequenceEqual(Hash(n)));
            WireRecord? Cover(DnsName n)
            {
                var h = Hash(n);
                return chain.FirstOrDefault(r =>
                {
                    var owner = OwnerHash(r);
                    var next = r.AsNsec3().NextHashed;
                    var after = h.AsSpan().SequenceCompareTo(owner) > 0;
                    var before = h.AsSpan().SequenceCompareTo(next) < 0;
                    return next.AsSpan().SequenceCompareTo(owner) <= 0 ? after || before : after && before;
                });
            }

            if (nodata && wildcardNoData is null && Match(name) is { } match)
            {
                picked.Add(match);
            }
            else
            {
                // The closest encloser proof (RFC 5155 §7.2.1) and the wildcard's NSEC3; a wildcard answer only needs
                // the NSEC3 that covers the next closer name.
                var closest = wildcardAnswer?.Parent ?? wildcardNoData?.Parent ?? ClosestProvable(name, zone.Apex, Match);
                var nextCloser = name.Ancestor(closest.LabelCount + 1);
                if (wildcardAnswer is null)
                {
                    picked.Add(Match(closest)!);
                }

                picked.Add(Cover(nextCloser)!);
                if (wildcardAnswer is null)
                {
                    var wildcard = closest.Prepend("*");
                    picked.Add((wildcardNoData is not null ? Match(wildcard) : Cover(wildcard)) ?? Match(wildcard)!);
                }
            }
        }

        var unique = picked.Where(p => p is not null).DistinctBy(p => p.Owner).ToList();
        var signatures = records.Where(r => r.Type == RrType.RRSIG && unique.Any(p => p.Owner == r.Owner && r.AsRrsig().TypeCovered == p.Type));
        return [.. unique, .. signatures];
    }

    /// <summary>
    /// Returns the closest ancestor of <paramref name="name"/> that has records at or below it, or the apex.
    /// </summary>
    private static DnsName ClosestExisting(List<WireRecord> records, DnsName apex, DnsName name)
    {
        var closest = name.Parent;
        while (closest != apex && !records.Any(r => r.Type is not (RrType.NSEC or RrType.RRSIG) && r.Owner.IsAtOrBelow(closest)))
        {
            closest = closest.Parent;
        }

        return closest;
    }

    /// <summary>
    /// Returns the closest ancestor of <paramref name="name"/> with a matching NSEC3 record, or the apex.
    /// </summary>
    private static DnsName ClosestProvable(DnsName name, DnsName apex, Func<DnsName, WireRecord?> match)
    {
        for (var candidate = name.Parent; ; candidate = candidate.Parent)
        {
            if (match(candidate) is not null || candidate == apex)
            {
                return candidate;
            }
        }
    }
}

/// <summary>
/// One test DNS server per name server of every zone of a <see cref="TestDnssecNetwork"/>, answering authoritatively.
/// Each name server gets a test address (192.0.2.x), an A record in its zone and glue in referrals. Create it before
/// <see cref="TestDnssecNetwork.SignAll"/> so the A records are signed.
/// </summary>
public sealed class TestAuthoritativeServers : IDisposable
{
    /// <summary>The server of each test address.</summary>
    private readonly Dictionary<IPAddress, TestDnsServer> _byAddress = [];
    private readonly TestDnssecNetwork _network;
    /// <summary>The zone copies some name servers serve instead of the network's zone, by name server.</summary>
    private readonly Dictionary<DnsName, TestSignedZone> _copies = [];

    /// <summary>
    /// Initializes a new instance of the <see cref="TestAuthoritativeServers"/> class, starting a server for each name
    /// server and adding its A record to the network.
    /// </summary>
    /// <param name="network">The network to serve, not signed yet.</param>
    public TestAuthoritativeServers(TestDnssecNetwork network)
    {
        _network = network;
        var next = 1;
        foreach (var zone in network.Zones.ToList())
        {
            foreach (var name in zone.NameServers.ToList())
            {
                var address = IPAddress.Parse($"192.0.2.{next++}");
                network.ServerAddresses[name] = address;
                network.Zones.Where(z => name.IsAtOrBelow(z.Apex)).MaxBy(z => z.Apex.LabelCount)?.Add($"{name.ToFqdn()} 3600 IN A {address}");
                var server = new TestDnsServer();
                var owner = zone;
                var nsName = name;
                server.Handler = q => network.AnswerAuthoritative(_copies.GetValueOrDefault(nsName) ?? owner, q.QuestionName, q.QuestionType, q.Id);
                _byAddress[address] = server;
                Servers[name] = server;
            }
        }

        Root = network.ServerAddresses[network.Zone(".").NameServers.First()];
    }

    /// <summary>Gets the test address of the root zone's name server, the only root hint.</summary>
    public IPAddress Root { get; }

    /// <summary>Gets the server of each name server, by name.</summary>
    public Dictionary<DnsName, TestDnsServer> Servers { get; } = [];

    /// <summary>Returns the server of a name server.</summary>
    /// <param name="name">The name server's name.</param>
    /// <returns>The server.</returns>
    public TestDnsServer Server(string name) => Servers[DnsName.Parse(name)];

    /// <summary>Makes one name server serve a different copy of its zone.</summary>
    /// <param name="nameServer">The name server's name.</param>
    /// <param name="copy">The zone to serve, e.g. from <see cref="TestSignedZone.Clone"/>.</param>
    public void Serve(string nameServer, TestSignedZone copy) => _copies[DnsName.Parse(nameServer)] = copy;

    /// <summary>Gets the function that maps a name server's test address to its server's loopback endpoint.</summary>
    public Func<IPAddress, IPEndPoint> Endpoint => a => new IPEndPoint(IPAddress.Loopback, _byAddress[a].Port);

    /// <summary>
    /// Creates a source that walks down from the root through these servers, with one UDP try per query.
    /// </summary>
    /// <param name="timeout">The timeout of each query (default 2 seconds).</param>
    /// <returns>The source.</returns>
    public AuthoritativeSource Source(TimeSpan? timeout = null) =>
        new(new DnsWireClient(timeout ?? TimeSpan.FromSeconds(2), udpAttempts: 1), [Root], Endpoint);

    /// <inheritdoc />
    public void Dispose()
    {
        foreach (var server in _byAddress.Values)
        {
            server.Dispose();
        }
    }
}
