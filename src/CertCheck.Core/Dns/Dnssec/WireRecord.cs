using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Text;

namespace CertCheck.Core.Dns.Dnssec;

/// <summary>Resource record type codes used by the DNSSEC code, and their mnemonics.</summary>
public static class RrType
{
    /// <summary>IPv4 address.</summary>
    public const int A = 1;
    /// <summary>Authoritative name server.</summary>
    public const int NS = 2;
    /// <summary>Canonical name (an alias).</summary>
    public const int CNAME = 5;
    /// <summary>Start of a zone of authority.</summary>
    public const int SOA = 6;
    /// <summary>Domain name pointer (reverse lookup).</summary>
    public const int PTR = 12;
    /// <summary>Mail exchange.</summary>
    public const int MX = 15;
    /// <summary>Text strings.</summary>
    public const int TXT = 16;
    /// <summary>IPv6 address.</summary>
    public const int AAAA = 28;
    /// <summary>Service location.</summary>
    public const int SRV = 33;
    /// <summary>Naming authority pointer.</summary>
    public const int NAPTR = 35;
    /// <summary>Redirection of a whole subtree (RFC 6672).</summary>
    public const int DNAME = 39;
    /// <summary>EDNS pseudo-record (RFC 6891).</summary>
    public const int OPT = 41;
    /// <summary>Delegation signer (RFC 4034 §5).</summary>
    public const int DS = 43;
    /// <summary>Signature over an RRset (RFC 4034 §3).</summary>
    public const int RRSIG = 46;
    /// <summary>Next secure record, for authenticated denial of existence (RFC 4034 §4).</summary>
    public const int NSEC = 47;
    /// <summary>Zone public key (RFC 4034 §2).</summary>
    public const int DNSKEY = 48;
    /// <summary>Hashed next secure record (RFC 5155 §3).</summary>
    public const int NSEC3 = 50;
    /// <summary>NSEC3 parameters of a zone (RFC 5155 §4).</summary>
    public const int NSEC3PARAM = 51;
    /// <summary>TLS certificate association, for DANE (RFC 6698).</summary>
    public const int TLSA = 52;
    /// <summary>Child copy of a DS record, for the parent to pick up (RFC 7344).</summary>
    public const int CDS = 59;
    /// <summary>Child copy of a DNSKEY record, for the parent to pick up (RFC 7344).</summary>
    public const int CDNSKEY = 60;
    /// <summary>Certification authority authorization.</summary>
    public const int CAA = 257;

    /// <summary>The mnemonics of the type codes.</summary>
    private static readonly Dictionary<int, string> Names = new()
    {
        [1] = "A", [2] = "NS", [3] = "MD", [4] = "MF", [5] = "CNAME", [6] = "SOA", [7] = "MB", [8] = "MG", [9] = "MR", [10] = "NULL",
        [11] = "WKS", [12] = "PTR", [13] = "HINFO", [14] = "MINFO", [15] = "MX", [16] = "TXT", [17] = "RP", [18] = "AFSDB",
        [21] = "RT", [24] = "SIG", [25] = "KEY", [26] = "PX", [28] = "AAAA", [29] = "LOC", [30] = "NXT", [33] = "SRV", [35] = "NAPTR",
        [36] = "KX", [37] = "CERT", [38] = "A6", [39] = "DNAME", [41] = "OPT", [42] = "APL", [43] = "DS", [44] = "SSHFP",
        [45] = "IPSECKEY", [46] = "RRSIG", [47] = "NSEC", [48] = "DNSKEY", [49] = "DHCID", [50] = "NSEC3", [51] = "NSEC3PARAM",
        [52] = "TLSA", [53] = "SMIMEA", [55] = "HIP", [59] = "CDS", [60] = "CDNSKEY", [61] = "OPENPGPKEY", [62] = "CSYNC",
        [63] = "ZONEMD", [64] = "SVCB", [65] = "HTTPS", [99] = "SPF", [108] = "EUI48", [109] = "EUI64", [256] = "URI", [257] = "CAA",
    };

    /// <summary>The type codes by mnemonic, case-insensitive.</summary>
    private static readonly Dictionary<string, int> Codes = Names.ToDictionary(p => p.Value, p => p.Key, StringComparer.OrdinalIgnoreCase);

    /// <summary>Returns the mnemonic of a type, e.g. "A" or "NSEC3", or "TYPE1234" for a type without one.</summary>
    /// <param name="type">The type code.</param>
    /// <returns>The mnemonic.</returns>
    public static string Name(int type) => Names.TryGetValue(type, out var name) ? name : $"TYPE{type.ToString(CultureInfo.InvariantCulture)}";

    /// <summary>Parses a type mnemonic, or the generic "TYPEnnn" form.</summary>
    /// <param name="text">The mnemonic, in any case.</param>
    /// <returns>The type code, or null when the text isn't a known mnemonic or a valid "TYPEnnn".</returns>
    public static int? Parse(string text) =>
        Codes.TryGetValue(text, out var code) ? code
        : text.StartsWith("TYPE", StringComparison.OrdinalIgnoreCase) && int.TryParse(text.AsSpan(4), NumberStyles.None, CultureInfo.InvariantCulture, out var number) && number <= 65535 ? number
        : null;
}

/// <summary>
/// One resource record as received. <see cref="Rdata"/> holds the record data exactly as sent, except that compressed
/// names inside the record types that may carry them are expanded (so the data can be checked against signatures).
/// </summary>
/// <param name="owner">The owner name.</param>
/// <param name="type">The record type code.</param>
/// <param name="class">The record class (1 for IN).</param>
/// <param name="ttl">The time to live, in seconds.</param>
/// <param name="rdata">The record data, with compressed names expanded.</param>
public sealed class WireRecord(DnsName owner, int type, int @class, uint ttl, byte[] rdata)
{
    /// <summary>Gets the owner name.</summary>
    public DnsName Owner { get; } = owner;
    /// <summary>Gets the record type code.</summary>
    public int Type { get; } = type;
    /// <summary>Gets the record class (1 for IN).</summary>
    public int Class { get; } = @class;
    /// <summary>Gets the time to live, in seconds.</summary>
    public uint Ttl { get; } = ttl;
    /// <summary>Gets the record data as sent, with compressed names expanded.</summary>
    public byte[] Rdata { get; } = rdata;

    /// <summary>Gets the mnemonic of the record type.</summary>
    public string TypeName => RrType.Name(Type);

    /// <summary>Gets the record data in presentation (zone-file) format.</summary>
    public string DataText => RdataFormat.Format(Type, Rdata);

    /// <summary>Returns the record in zone-file format, e.g. "www.example.com. 3600 IN A 192.0.2.1".</summary>
    /// <returns>The record as text.</returns>
    public override string ToString() => $"{Owner.ToFqdn()} {Ttl.ToString(CultureInfo.InvariantCulture)} IN {TypeName} {DataText}";

    /// <summary>
    /// Returns the record data in canonical form (RFC 4034 §6.2): names inside the data lower-cased for the types that
    /// need it.
    /// </summary>
    /// <returns>The canonical record data.</returns>
    public byte[] CanonicalRdata() => RdataLayout.Canonical(Type, Rdata);

    /// <summary>
    /// Returns whether <paramref name="other"/> has the same owner, type and data (the TTL is ignored, and names are
    /// compared case-insensitively).
    /// </summary>
    /// <param name="other">The record to compare with.</param>
    /// <returns>True when the records hold the same data.</returns>
    public bool SameData(WireRecord other) =>
        Type == other.Type && Owner == other.Owner && CanonicalRdata().AsSpan().SequenceEqual(other.CanonicalRdata());

    /// <summary>Parses the record data as DNSKEY (or CDNSKEY) data.</summary>
    /// <returns>The parsed data.</returns>
    /// <exception cref="FormatException">The record data is malformed.</exception>
    public DnsKeyData AsDnsKey() => DnsKeyData.Parse(Rdata);
    /// <summary>Parses the record data as DS (or CDS) data.</summary>
    /// <returns>The parsed data.</returns>
    /// <exception cref="FormatException">The record data is malformed.</exception>
    public DsData AsDs() => DsData.Parse(Rdata);
    /// <summary>Parses the record data as RRSIG data.</summary>
    /// <returns>The parsed data.</returns>
    /// <exception cref="FormatException">The record data is malformed.</exception>
    public RrsigData AsRrsig() => RrsigData.Parse(Rdata);
    /// <summary>Parses the record data as NSEC data.</summary>
    /// <returns>The parsed data.</returns>
    /// <exception cref="FormatException">The record data is malformed.</exception>
    public NsecData AsNsec() => NsecData.Parse(Rdata);
    /// <summary>Parses the record data as NSEC3 data.</summary>
    /// <returns>The parsed data.</returns>
    /// <exception cref="FormatException">The record data is malformed.</exception>
    public Nsec3Data AsNsec3() => Nsec3Data.Parse(Rdata);
    /// <summary>Parses the record data as NSEC3PARAM data.</summary>
    /// <returns>The parsed data.</returns>
    /// <exception cref="FormatException">The record data is malformed.</exception>
    public Nsec3ParamData AsNsec3Param() => Nsec3ParamData.Parse(Rdata);
    /// <summary>Parses the record data as SOA data.</summary>
    /// <returns>The parsed data.</returns>
    /// <exception cref="FormatException">The record data is malformed.</exception>
    public SoaData AsSoa() => SoaData.Parse(Rdata);
    /// <summary>Parses the record data as TLSA data.</summary>
    /// <returns>The parsed data.</returns>
    /// <exception cref="FormatException">The record data is malformed.</exception>
    public TlsaData AsTlsa() => TlsaData.Parse(Rdata);

    /// <summary>Returns the name in an NS, CNAME, DNAME or PTR record.</summary>
    /// <returns>The name.</returns>
    /// <exception cref="FormatException">The record data is malformed.</exception>
    public DnsName AsName()
    {
        var position = 0;
        return RdataReader.ReadName(Rdata, ref position);
    }

    /// <summary>Returns the address in an A or AAAA record.</summary>
    /// <returns>The address, or null for another type or data of the wrong length.</returns>
    public IPAddress? AsAddress() => Type switch
    {
        RrType.A when Rdata.Length == 4 => new IPAddress(Rdata),
        RrType.AAAA when Rdata.Length == 16 => new IPAddress(Rdata),
        _ => null,
    };
}

/// <summary>DNSKEY or CDNSKEY data (RFC 4034 §2).</summary>
/// <param name="Flags">The flags field.</param>
/// <param name="Protocol">The protocol field (3 for DNSSEC).</param>
/// <param name="Algorithm">The DNSSEC algorithm number.</param>
/// <param name="PublicKey">The public key field.</param>
/// <param name="KeyTag">The key tag computed from the record data (RFC 4034 Appendix B).</param>
public sealed record DnsKeyData(int Flags, int Protocol, int Algorithm, byte[] PublicKey, int KeyTag)
{
    /// <summary>Gets a value indicating whether the Zone Key flag (bit 7) is set: the key can sign zone data.</summary>
    public bool IsZoneKey => (Flags & 0x0100) != 0;

    /// <summary>
    /// Gets a value indicating whether the Secure Entry Point flag (bit 15) is set: by convention, a key-signing key.
    /// </summary>
    public bool IsSep => (Flags & 0x0001) != 0;

    /// <summary>Gets a value indicating whether the REVOKE flag (RFC 5011) is set.</summary>
    public bool IsRevoked => (Flags & 0x0080) != 0;

    /// <summary>Parses DNSKEY or CDNSKEY record data.</summary>
    /// <param name="rdata">The record data.</param>
    /// <returns>The parsed data.</returns>
    /// <exception cref="FormatException">The record data is too short.</exception>
    public static DnsKeyData Parse(byte[] rdata)
    {
        RdataReader.Require(rdata, 4, "DNSKEY");
        return new DnsKeyData(BinaryPrimitives.ReadUInt16BigEndian(rdata), rdata[2], rdata[3], rdata[4..], DnssecCrypto.KeyTag(rdata));
    }
}

/// <summary>DS or CDS data (RFC 4034 §5).</summary>
/// <param name="KeyTag">The key tag of the DNSKEY it points to.</param>
/// <param name="Algorithm">The algorithm of that DNSKEY.</param>
/// <param name="DigestType">The digest type.</param>
/// <param name="Digest">The digest of that DNSKEY.</param>
public sealed record DsData(int KeyTag, int Algorithm, int DigestType, byte[] Digest)
{
    /// <summary>Gets a value indicating whether this is the CDS "delete" record (RFC 8078 §4): 0 0 0 00.</summary>
    public bool IsDelete => KeyTag == 0 && Algorithm == 0 && DigestType == 0;

    /// <summary>Parses DS or CDS record data.</summary>
    /// <param name="rdata">The record data.</param>
    /// <returns>The parsed data.</returns>
    /// <exception cref="FormatException">The record data is too short.</exception>
    public static DsData Parse(byte[] rdata)
    {
        RdataReader.Require(rdata, 4, "DS");
        return new DsData(BinaryPrimitives.ReadUInt16BigEndian(rdata), rdata[2], rdata[3], rdata[4..]);
    }
}

/// <summary>RRSIG data (RFC 4034 §3).</summary>
/// <param name="TypeCovered">The type of the RRset it covers.</param>
/// <param name="Algorithm">The DNSSEC algorithm number.</param>
/// <param name="Labels">
/// The label count of the signed owner name, not counting a wildcard label (fewer than the owner's labels when the
/// answer was expanded from a wildcard).
/// </param>
/// <param name="OriginalTtl">The TTL of the RRset as signed.</param>
/// <param name="Expiration">The end of the validity period, as a 32-bit serial time (RFC 4034 §3.1.5).</param>
/// <param name="Inception">The start of the validity period, as a 32-bit serial time.</param>
/// <param name="KeyTag">The key tag of the DNSKEY that made the signature.</param>
/// <param name="Signer">The name of the zone that signed it.</param>
/// <param name="Signature">The signature.</param>
/// <param name="SignedPrefix">
/// The RDATA without the signature, with the signer's name in canonical form: the start of the signed data (RFC 4034
/// §3.1.8.1).
/// </param>
public sealed record RrsigData(int TypeCovered, int Algorithm, int Labels, uint OriginalTtl, uint Expiration, uint Inception, int KeyTag,
    DnsName Signer, byte[] Signature, byte[] SignedPrefix)
{
    /// <summary>Parses RRSIG record data.</summary>
    /// <param name="rdata">The record data.</param>
    /// <returns>The parsed data.</returns>
    /// <exception cref="FormatException">The record data is malformed.</exception>
    public static RrsigData Parse(byte[] rdata)
    {
        RdataReader.Require(rdata, 19, "RRSIG");
        var position = 18;
        var signer = RdataReader.ReadName(rdata, ref position);
        var prefix = new byte[18 + signer.WireLength];
        rdata.AsSpan(0, 18).CopyTo(prefix);
        signer.ToCanonicalWire().CopyTo(prefix, 18);
        return new RrsigData(BinaryPrimitives.ReadUInt16BigEndian(rdata), rdata[2], rdata[3], BinaryPrimitives.ReadUInt32BigEndian(rdata.AsSpan(4)),
            BinaryPrimitives.ReadUInt32BigEndian(rdata.AsSpan(8)), BinaryPrimitives.ReadUInt32BigEndian(rdata.AsSpan(12)),
            BinaryPrimitives.ReadUInt16BigEndian(rdata.AsSpan(16)), signer, rdata[position..], prefix);
    }

    /// <summary>
    /// Returns the expiration as a date, the way it is most likely meant (serial arithmetic around
    /// <paramref name="now"/>, RFC 4034 §3.1.5).
    /// </summary>
    /// <param name="now">The current time.</param>
    /// <returns>The date nearest to <paramref name="now"/> with this expiration value.</returns>
    public DateTimeOffset ExpirationDate(DateTimeOffset now) => SerialTime.ToDate(Expiration, now);

    /// <summary>
    /// Returns the inception as a date, the way it is most likely meant (serial arithmetic around
    /// <paramref name="now"/>).
    /// </summary>
    /// <param name="now">The current time.</param>
    /// <returns>The date nearest to <paramref name="now"/> with this inception value.</returns>
    public DateTimeOffset InceptionDate(DateTimeOffset now) => SerialTime.ToDate(Inception, now);
}

/// <summary>NSEC data (RFC 4034 §4).</summary>
/// <param name="Next">The next owner name in the zone's canonical order.</param>
/// <param name="Types">The types that exist at the owner name.</param>
public sealed record NsecData(DnsName Next, IReadOnlySet<int> Types)
{
    /// <summary>Parses NSEC record data.</summary>
    /// <param name="rdata">The record data.</param>
    /// <returns>The parsed data.</returns>
    /// <exception cref="FormatException">The record data is malformed.</exception>
    public static NsecData Parse(byte[] rdata)
    {
        var position = 0;
        var next = RdataReader.ReadName(rdata, ref position);
        return new NsecData(next, TypeBitmap.Decode(rdata.AsSpan(position)));
    }
}

/// <summary>NSEC3 data (RFC 5155 §3).</summary>
/// <param name="HashAlgorithm">The hash algorithm (1 for SHA-1).</param>
/// <param name="Flags">The flags field.</param>
/// <param name="Iterations">The number of extra hash iterations.</param>
/// <param name="Salt">The salt.</param>
/// <param name="NextHashed">The hash of the next owner name in hash order.</param>
/// <param name="Types">The types that exist at the original owner name.</param>
public sealed record Nsec3Data(int HashAlgorithm, int Flags, int Iterations, byte[] Salt, byte[] NextHashed, IReadOnlySet<int> Types)
{
    /// <summary>
    /// Gets a value indicating whether the Opt-Out flag is set: insecure delegations in the covered range may be left
    /// out.
    /// </summary>
    public bool OptOut => (Flags & 1) != 0;

    /// <summary>Parses NSEC3 record data.</summary>
    /// <param name="rdata">The record data.</param>
    /// <returns>The parsed data.</returns>
    /// <exception cref="FormatException">The record data is malformed.</exception>
    public static Nsec3Data Parse(byte[] rdata)
    {
        RdataReader.Require(rdata, 5, "NSEC3");
        var saltLength = rdata[4];
        RdataReader.Require(rdata, 6 + saltLength, "NSEC3");
        var hashLength = rdata[5 + saltLength];
        var hashStart = 6 + saltLength;
        RdataReader.Require(rdata, hashStart + hashLength, "NSEC3");
        return new Nsec3Data(rdata[0], rdata[1], BinaryPrimitives.ReadUInt16BigEndian(rdata.AsSpan(2)), rdata[5..(5 + saltLength)],
            rdata[hashStart..(hashStart + hashLength)], TypeBitmap.Decode(rdata.AsSpan(hashStart + hashLength)));
    }
}

/// <summary>NSEC3PARAM data (RFC 5155 §4).</summary>
/// <param name="HashAlgorithm">The hash algorithm (1 for SHA-1).</param>
/// <param name="Flags">The flags field.</param>
/// <param name="Iterations">The number of extra hash iterations.</param>
/// <param name="Salt">The salt.</param>
public sealed record Nsec3ParamData(int HashAlgorithm, int Flags, int Iterations, byte[] Salt)
{
    /// <summary>Parses NSEC3PARAM record data.</summary>
    /// <param name="rdata">The record data.</param>
    /// <returns>The parsed data.</returns>
    /// <exception cref="FormatException">The record data is too short.</exception>
    public static Nsec3ParamData Parse(byte[] rdata)
    {
        RdataReader.Require(rdata, 5, "NSEC3PARAM");
        RdataReader.Require(rdata, 5 + rdata[4], "NSEC3PARAM");
        return new Nsec3ParamData(rdata[0], rdata[1], BinaryPrimitives.ReadUInt16BigEndian(rdata.AsSpan(2)), rdata[5..(5 + rdata[4])]);
    }
}

/// <summary>SOA data.</summary>
/// <param name="PrimaryServer">The primary name server of the zone (MNAME).</param>
/// <param name="Responsible">The mailbox of the person responsible for the zone, as a name (RNAME).</param>
/// <param name="Serial">The zone's serial number.</param>
/// <param name="Refresh">How often secondaries check for updates, in seconds.</param>
/// <param name="Retry">How long secondaries wait before retrying a failed refresh, in seconds.</param>
/// <param name="Expire">How long secondaries keep serving the zone without a successful refresh, in seconds.</param>
/// <param name="Minimum">The MINIMUM field, in seconds (the TTL for negative answers).</param>
public sealed record SoaData(DnsName PrimaryServer, DnsName Responsible, uint Serial, uint Refresh, uint Retry, uint Expire, uint Minimum)
{
    /// <summary>Parses SOA record data.</summary>
    /// <param name="rdata">The record data.</param>
    /// <returns>The parsed data.</returns>
    /// <exception cref="FormatException">The record data is malformed.</exception>
    public static SoaData Parse(byte[] rdata)
    {
        var position = 0;
        var mname = RdataReader.ReadName(rdata, ref position);
        var rname = RdataReader.ReadName(rdata, ref position);
        RdataReader.Require(rdata, position + 20, "SOA");
        var values = Enumerable.Range(0, 5).Select(i => BinaryPrimitives.ReadUInt32BigEndian(rdata.AsSpan(position + (4 * i)))).ToArray();
        return new SoaData(mname, rname, values[0], values[1], values[2], values[3], values[4]);
    }
}

/// <summary>TLSA data (RFC 6698 §2).</summary>
/// <param name="Usage">The certificate usage field.</param>
/// <param name="Selector">The selector field: which part of the certificate is matched.</param>
/// <param name="MatchingType">The matching type field: how the certificate data is matched.</param>
/// <param name="Data">The certificate association data.</param>
public sealed record TlsaData(int Usage, int Selector, int MatchingType, byte[] Data)
{
    /// <summary>Parses TLSA record data.</summary>
    /// <param name="rdata">The record data.</param>
    /// <returns>The parsed data.</returns>
    /// <exception cref="FormatException">The record data is too short.</exception>
    public static TlsaData Parse(byte[] rdata)
    {
        RdataReader.Require(rdata, 3, "TLSA");
        return new TlsaData(rdata[0], rdata[1], rdata[2], rdata[3..]);
    }
}

/// <summary>Reads uncompressed names and checks lengths inside record data.</summary>
internal static class RdataReader
{
    /// <summary>
    /// Throws a <see cref="FormatException"/> when the record data is shorter than <paramref name="length"/>.
    /// </summary>
    /// <param name="rdata">The record data.</param>
    /// <param name="length">The length needed, in bytes.</param>
    /// <param name="type">The type mnemonic, for the error message.</param>
    /// <exception cref="FormatException">The record data is too short.</exception>
    public static void Require(byte[] rdata, int length, string type)
    {
        if (rdata.Length < length)
        {
            throw new FormatException($"The {type} record data is too short.");
        }
    }

    /// <summary>Reads an uncompressed name (record data never holds compression pointers once decoded).</summary>
    /// <param name="data">The record data.</param>
    /// <param name="position">The offset of the name; moved past it.</param>
    /// <returns>The name.</returns>
    /// <exception cref="FormatException">The name is malformed or runs past the end of the data.</exception>
    public static DnsName ReadName(ReadOnlySpan<byte> data, ref int position)
    {
        var labels = new List<byte[]>();
        while (true)
        {
            if (position >= data.Length)
            {
                throw new FormatException("A name in the record data runs past its end.");
            }

            var length = data[position++];
            if (length == 0)
            {
                return DnsName.FromLabels(labels);
            }

            if (length > DnsName.MaxLabelLength || position + length > data.Length)
            {
                throw new FormatException("A name in the record data is malformed.");
            }

            labels.Add(data.Slice(position, length).ToArray());
            position += length;
        }
    }
}

/// <summary>
/// Where names sit inside the record data of the types that carry them: the types whose names may be compressed in
/// messages and are lower-cased in canonical form (RFC 4034 §6.2 as corrected by RFC 6840 §5.1, which takes NSEC out).
/// </summary>
internal static class RdataLayout
{
    /// <summary>A layout field that is a domain name.</summary>
    private const int Name = -1;
    /// <summary>A layout field that is a character-string (a length byte, then that many bytes).</summary>
    private const int CharString = -2;

    /// <summary>
    /// The fields of each type's record data, in order: <see cref="Name"/>, <see cref="CharString"/>, or a count of
    /// fixed bytes.
    /// </summary>
    private static readonly Dictionary<int, int[]> Layouts = new()
    {
        [2] = [Name], [3] = [Name], [4] = [Name], [5] = [Name], [7] = [Name], [8] = [Name], [9] = [Name], [12] = [Name], [39] = [Name],
        [15] = [2, Name], [18] = [2, Name], [21] = [2, Name], [36] = [2, Name],
        [6] = [Name, Name, 20],
        [14] = [Name, Name], [17] = [Name, Name],
        [26] = [2, Name, Name],
        [33] = [6, Name],
        [35] = [4, CharString, CharString, CharString, Name],
    };

    /// <summary>Returns whether the record data of a type carries names.</summary>
    /// <param name="type">The type code.</param>
    /// <returns>True for the types with a layout.</returns>
    public static bool HasNames(int type) => Layouts.ContainsKey(type);

    /// <summary>Expands the compressed names in the record data of a type that carries names.</summary>
    /// <param name="type">The type code; it must have a layout.</param>
    /// <param name="message">The whole message, which compression pointers refer to.</param>
    /// <param name="start">The offset of the record data in the message.</param>
    /// <param name="length">The length of the record data.</param>
    /// <param name="readName">
    /// Reads a (possibly compressed) name at the position in the message and moves past it.
    /// </param>
    /// <returns>The record data with names uncompressed.</returns>
    /// <exception cref="FormatException">The record data doesn't fit the type's layout.</exception>
    public static byte[] Expand(int type, ReadOnlySpan<byte> message, int start, int length, ReadName readName)
    {
        var layout = Layouts[type];
        var output = new List<byte>(length + 32);
        var position = start;
        var end = start + length;
        foreach (var field in layout)
        {
            switch (field)
            {
                case Name:
                    output.AddRange(readName(message, ref position).ToWire());
                    break;
                case CharString:
                    if (position >= end || position + 1 + message[position] > end)
                    {
                        throw new FormatException("A record's data is malformed.");
                    }

                    output.AddRange(message.Slice(position, 1 + message[position]).ToArray());
                    position += 1 + message[position];
                    break;
                default:
                    if (position + field > end)
                    {
                        throw new FormatException("A record's data is too short.");
                    }

                    output.AddRange(message.Slice(position, field).ToArray());
                    position += field;
                    break;
            }

            if (position > end)
            {
                throw new FormatException("A record's data is malformed.");
            }
        }

        if (position != end)
        {
            throw new FormatException("A record's data has extra bytes.");
        }

        return output.ToArray();
    }

    /// <summary>Reads a (possibly compressed) name in a message and moves past it.</summary>
    /// <param name="message">The whole message.</param>
    /// <param name="position">The offset of the name; moved past it.</param>
    /// <returns>The name.</returns>
    public delegate DnsName ReadName(ReadOnlySpan<byte> message, ref int position);

    /// <summary>Returns the canonical record data: names inside it lower-cased, for the types with a layout.</summary>
    /// <param name="type">The type code.</param>
    /// <param name="rdata">The record data, with names uncompressed.</param>
    /// <returns>The canonical record data; the same array for a type without names.</returns>
    public static byte[] Canonical(int type, byte[] rdata)
    {
        if (!Layouts.TryGetValue(type, out var layout))
        {
            return rdata;
        }

        var output = rdata.ToArray();
        var position = 0;
        foreach (var field in layout)
        {
            switch (field)
            {
                case Name:
                    while (position < output.Length && output[position] != 0)
                    {
                        var labelLength = output[position];
                        for (var i = position + 1; i <= position + labelLength && i < output.Length; i++)
                        {
                            output[i] = DnsName.Lower(output[i]);
                        }

                        position += labelLength + 1;
                    }

                    position++;
                    break;
                case CharString:
                    position += position < output.Length ? 1 + output[position] : 0;
                    break;
                default:
                    position += field;
                    break;
            }
        }

        return output;
    }
}

/// <summary>The type bitmaps of NSEC and NSEC3 records (RFC 4034 §4.1.2).</summary>
public static class TypeBitmap
{
    /// <summary>Decodes a type bitmap.</summary>
    /// <param name="data">The bitmap: windows of a window number, a length and that many bitmap bytes.</param>
    /// <returns>The types listed, in ascending order.</returns>
    /// <exception cref="FormatException">The bitmap is malformed.</exception>
    public static IReadOnlySet<int> Decode(ReadOnlySpan<byte> data)
    {
        var types = new SortedSet<int>();
        var position = 0;
        while (position < data.Length)
        {
            if (position + 2 > data.Length)
            {
                throw new FormatException("The type bitmap is malformed.");
            }

            var window = data[position];
            var length = data[position + 1];
            if (length is 0 or > 32 || position + 2 + length > data.Length)
            {
                throw new FormatException("The type bitmap is malformed.");
            }

            for (var i = 0; i < length; i++)
            {
                var bits = data[position + 2 + i];
                for (var bit = 0; bit < 8; bit++)
                {
                    if ((bits & (0x80 >> bit)) != 0)
                    {
                        types.Add((window * 256) + (i * 8) + bit);
                    }
                }
            }

            position += 2 + length;
        }

        return types;
    }

    /// <summary>Encodes types as a type bitmap.</summary>
    /// <param name="types">The types to list.</param>
    /// <returns>The bitmap.</returns>
    public static byte[] Encode(IEnumerable<int> types)
    {
        var output = new List<byte>();
        foreach (var window in types.Distinct().OrderBy(t => t).GroupBy(t => t / 256))
        {
            var bitmap = new byte[32];
            var used = 0;
            foreach (var type in window)
            {
                var offset = type % 256;
                bitmap[offset / 8] |= (byte)(0x80 >> (offset % 8));
                used = Math.Max(used, (offset / 8) + 1);
            }

            output.Add((byte)window.Key);
            output.Add((byte)used);
            output.AddRange(bitmap.Take(used));
        }

        return output.ToArray();
    }
}

/// <summary>
/// Base32 with the extended hex alphabet (RFC 4648 §7), without padding: NSEC3 owner names and next hashes.
/// </summary>
public static class Base32Hex
{
    /// <summary>The base32hex alphabet, in lower case.</summary>
    private const string Alphabet = "0123456789abcdefghijklmnopqrstuv";

    /// <summary>Encodes bytes as lower-case base32hex, without padding.</summary>
    /// <param name="data">The bytes to encode.</param>
    /// <returns>The encoded text.</returns>
    public static string Encode(ReadOnlySpan<byte> data)
    {
        var text = new StringBuilder((data.Length * 8 + 4) / 5);
        var buffer = 0;
        var bits = 0;
        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                text.Append(Alphabet[(buffer >> (bits - 5)) & 31]);
                bits -= 5;
            }
        }

        if (bits > 0)
        {
            text.Append(Alphabet[(buffer << (5 - bits)) & 31]);
        }

        return text.ToString();
    }

    /// <summary>Decodes base32hex text, ignoring case and trailing padding.</summary>
    /// <param name="text">The text to decode.</param>
    /// <returns>The decoded bytes, or null when the text isn't base32hex.</returns>
    public static byte[]? Decode(string text)
    {
        var output = new List<byte>();
        var buffer = 0;
        var bits = 0;
        foreach (var c in text.TrimEnd('='))
        {
            var value = Alphabet.IndexOf(char.ToLowerInvariant(c), StringComparison.Ordinal);
            if (value < 0)
            {
                return null;
            }

            buffer = (buffer << 5) | value;
            bits += 5;
            if (bits >= 8)
            {
                output.Add((byte)(buffer >> (bits - 8)));
                bits -= 8;
            }
        }

        return output.ToArray();
    }
}

/// <summary>RRSIG times: 32-bit seconds compared with serial number arithmetic (RFC 4034 §3.1.5, RFC 1982).</summary>
public static class SerialTime
{
    /// <summary>Returns the 32-bit value for a date: its Unix time, modulo 2^32.</summary>
    /// <param name="date">The date.</param>
    /// <returns>The 32-bit value.</returns>
    public static uint FromDate(DateTimeOffset date) => unchecked((uint)date.ToUnixTimeSeconds());

    /// <summary>Returns the date nearest to <paramref name="now"/> that has the 32-bit value.</summary>
    /// <param name="value">The 32-bit value.</param>
    /// <param name="now">The current time.</param>
    /// <returns>The date.</returns>
    public static DateTimeOffset ToDate(uint value, DateTimeOffset now)
    {
        var nowSeconds = now.ToUnixTimeSeconds();
        var delta = unchecked((int)(value - (uint)nowSeconds));
        return DateTimeOffset.FromUnixTimeSeconds(nowSeconds + delta);
    }

    /// <summary>
    /// Returns whether <paramref name="a"/> is after <paramref name="b"/> in serial number arithmetic.
    /// </summary>
    /// <param name="a">The first value.</param>
    /// <param name="b">The second value.</param>
    /// <returns>True when <paramref name="a"/> is later.</returns>
    public static bool IsAfter(uint a, uint b) => a != b && unchecked((int)(a - b)) > 0;

    /// <summary>
    /// Formats the 32-bit value as a UTC date in the RRSIG presentation format, e.g. "20300101000000".
    /// </summary>
    /// <param name="value">The 32-bit value.</param>
    /// <param name="now">The current time, which picks the date the value most likely means.</param>
    /// <returns>The formatted date.</returns>
    public static string Format(uint value, DateTimeOffset now) =>
        ToDate(value, now).UtcDateTime.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture);
}

/// <summary>Presentation format of record data, for display and reports.</summary>
internal static class RdataFormat
{
    /// <summary>
    /// Formats record data in presentation format; data of an unknown type, or that can't be parsed, is shown in the
    /// generic format of RFC 3597.
    /// </summary>
    /// <param name="type">The type code.</param>
    /// <param name="rdata">The record data.</param>
    /// <returns>The presentation text.</returns>
    public static string Format(int type, byte[] rdata)
    {
        try
        {
            return type switch
            {
                RrType.A or RrType.AAAA when rdata.Length is 4 or 16 => new IPAddress(rdata).ToString(),
                RrType.NS or RrType.CNAME or RrType.DNAME or RrType.PTR => Name(rdata, 0),
                RrType.MX => $"{BinaryPrimitives.ReadUInt16BigEndian(rdata)} {Name(rdata, 2)}",
                RrType.SOA => FormatSoa(rdata),
                RrType.TXT => FormatTxt(rdata),
                RrType.DNSKEY or RrType.CDNSKEY => FormatDnsKey(rdata),
                RrType.DS or RrType.CDS => FormatDs(rdata),
                RrType.RRSIG => FormatRrsig(rdata),
                RrType.NSEC => FormatNsec(rdata),
                RrType.NSEC3 => FormatNsec3(rdata),
                RrType.NSEC3PARAM => FormatNsec3Param(rdata),
                RrType.TLSA => FormatTlsa(rdata),
                RrType.CAA when rdata.Length >= 2 && rdata.Length >= 2 + rdata[1] =>
                    $"{rdata[0]} {Encoding.ASCII.GetString(rdata, 2, rdata[1])} \"{Encoding.ASCII.GetString(rdata, 2 + rdata[1], rdata.Length - 2 - rdata[1])}\"",
                _ => Unknown(rdata),
            };
        }
        catch (FormatException)
        {
            return Unknown(rdata);
        }
    }

    /// <summary>Formats record data in the RFC 3597 generic format, e.g. <c>\# 4 C0000201</c>.</summary>
    private static string Unknown(byte[] rdata) =>
        rdata.Length == 0 ? "\\# 0" : $"\\# {rdata.Length.ToString(CultureInfo.InvariantCulture)} {Convert.ToHexString(rdata)}";

    /// <summary>Formats the name at <paramref name="position"/> in the record data, with the trailing dot.</summary>
    private static string Name(byte[] rdata, int position) => RdataReader.ReadName(rdata, ref position).ToFqdn();

    /// <summary>Formats SOA data.</summary>
    private static string FormatSoa(byte[] rdata)
    {
        var soa = SoaData.Parse(rdata);
        return string.Create(CultureInfo.InvariantCulture,
            $"{soa.PrimaryServer.ToFqdn()} {soa.Responsible.ToFqdn()} {soa.Serial} {soa.Refresh} {soa.Retry} {soa.Expire} {soa.Minimum}");
    }

    /// <summary>Formats TXT data as quoted strings, with backslashes and quotes escaped.</summary>
    private static string FormatTxt(byte[] rdata)
    {
        var parts = new List<string>();
        var position = 0;
        while (position < rdata.Length)
        {
            var length = rdata[position];
            if (position + 1 + length > rdata.Length)
            {
                throw new FormatException("TXT data is malformed.");
            }

            parts.Add("\"" + Encoding.UTF8.GetString(rdata, position + 1, length).Replace("\\", "\\\\", StringComparison.Ordinal)
                .Replace("\"", "\\\"", StringComparison.Ordinal) + "\"");
            position += 1 + length;
        }

        return string.Join(' ', parts);
    }

    /// <summary>Formats DNSKEY or CDNSKEY data, with the public key in base64.</summary>
    private static string FormatDnsKey(byte[] rdata)
    {
        var key = DnsKeyData.Parse(rdata);
        return string.Create(CultureInfo.InvariantCulture, $"{key.Flags} {key.Protocol} {key.Algorithm} {Convert.ToBase64String(key.PublicKey)}");
    }

    /// <summary>
    /// Formats DS or CDS data, with the digest in hexadecimal ("00" when empty, as in the CDS delete record).
    /// </summary>
    private static string FormatDs(byte[] rdata)
    {
        var ds = DsData.Parse(rdata);
        return string.Create(CultureInfo.InvariantCulture, $"{ds.KeyTag} {ds.Algorithm} {ds.DigestType} {(ds.Digest.Length == 0 ? "00" : Convert.ToHexString(ds.Digest))}");
    }

    /// <summary>
    /// Formats RRSIG data, with the times as dates around the current time and the signature in base64.
    /// </summary>
    private static string FormatRrsig(byte[] rdata)
    {
        var sig = RrsigData.Parse(rdata);
        var now = DateTimeOffset.UtcNow;
        return string.Create(CultureInfo.InvariantCulture,
            $"{RrType.Name(sig.TypeCovered)} {sig.Algorithm} {sig.Labels} {sig.OriginalTtl} {SerialTime.Format(sig.Expiration, now)} " +
            $"{SerialTime.Format(sig.Inception, now)} {sig.KeyTag} {sig.Signer.ToFqdn()} {Convert.ToBase64String(sig.Signature)}");
    }

    /// <summary>Formats NSEC data.</summary>
    private static string FormatNsec(byte[] rdata)
    {
        var nsec = NsecData.Parse(rdata);
        return $"{nsec.Next.ToFqdn()} {string.Join(' ', nsec.Types.Select(RrType.Name))}".TrimEnd();
    }

    /// <summary>Formats NSEC3 data, with the next hash in base32hex.</summary>
    private static string FormatNsec3(byte[] rdata)
    {
        var nsec3 = Nsec3Data.Parse(rdata);
        return string.Create(CultureInfo.InvariantCulture,
            $"{nsec3.HashAlgorithm} {nsec3.Flags} {nsec3.Iterations} {Salt(nsec3.Salt)} {Base32Hex.Encode(nsec3.NextHashed)} {string.Join(' ', nsec3.Types.Select(RrType.Name))}")
            .TrimEnd();
    }

    /// <summary>Formats NSEC3PARAM data.</summary>
    private static string FormatNsec3Param(byte[] rdata)
    {
        var param = Nsec3ParamData.Parse(rdata);
        return string.Create(CultureInfo.InvariantCulture, $"{param.HashAlgorithm} {param.Flags} {param.Iterations} {Salt(param.Salt)}");
    }

    /// <summary>Formats TLSA data, with the certificate association data in hexadecimal.</summary>
    private static string FormatTlsa(byte[] rdata)
    {
        var tlsa = TlsaData.Parse(rdata);
        return string.Create(CultureInfo.InvariantCulture, $"{tlsa.Usage} {tlsa.Selector} {tlsa.MatchingType} {Convert.ToHexString(tlsa.Data)}");
    }

    /// <summary>Formats an NSEC3 salt in hexadecimal, or "-" when it is empty.</summary>
    private static string Salt(byte[] salt) => salt.Length == 0 ? "-" : Convert.ToHexString(salt);
}
