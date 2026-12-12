using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Text;
using CertCheck.Core.Dns.Dnssec;

namespace CertCheck.Core.Tests.Infrastructure;

/// <summary>
/// Parses zone-file text (RFC 1035 §5) into records, for test vectors copied from RFCs: comments, parentheses spanning
/// lines, omitted owners, TTLs and classes, and the record types the DNSSEC tests use.
/// </summary>
public static class ZoneText
{
    /// <summary>Parses zone-file text into records.</summary>
    /// <param name="text">The records; one may span lines inside parentheses.</param>
    /// <param name="origin">The origin for relative names and <c>@</c>, or null if every name is absolute.</param>
    /// <param name="defaultTtl">
    /// The TTL until a record states one; later records without a TTL use the last one.
    /// </param>
    /// <returns>The records, in order.</returns>
    /// <exception cref="FormatException">A record can't be parsed, or its type isn't supported.</exception>
    public static List<WireRecord> Parse(string text, string? origin = null, uint defaultTtl = 3600)
    {
        var originName = origin is null ? null : DnsName.Parse(origin);
        var records = new List<WireRecord>();
        DnsName? lastOwner = null;
        var lastTtl = defaultTtl;
        foreach (var (line, startsWithSpace) in Logical(text))
        {
            var tokens = Tokenize(line);
            if (tokens.Count == 0)
            {
                continue;
            }

            var index = 0;
            DnsName owner;
            if (startsWithSpace)
            {
                owner = lastOwner ?? throw new FormatException($"No owner for '{line}'.");
            }
            else
            {
                owner = Name(tokens[index++], originName);
            }

            var ttl = lastTtl;
            while (index < tokens.Count && (uint.TryParse(tokens[index], NumberStyles.None, CultureInfo.InvariantCulture, out var number) || tokens[index] is "IN" or "in"))
            {
                if (tokens[index] is not ("IN" or "in"))
                {
                    ttl = number;
                }

                index++;
            }

            var type = RrType.Parse(tokens[index++]) ?? throw new FormatException($"Unknown type in '{line}'.");
            var rdata = Rdata(type, tokens.Skip(index).ToList(), originName);
            records.Add(new WireRecord(owner, type, 1, ttl, rdata));
            lastOwner = owner;
            lastTtl = ttl;
        }

        return records;
    }

    /// <summary>Returns the records of one type at one owner.</summary>
    /// <param name="records">The records to search.</param>
    /// <param name="owner">The owner name.</param>
    /// <param name="type">The record type.</param>
    /// <returns>The matching records, in order.</returns>
    public static List<WireRecord> Select(this IEnumerable<WireRecord> records, string owner, int type) =>
        records.Where(r => r.Owner == DnsName.Parse(owner) && r.Type == type).ToList();

    /// <summary>
    /// Parses a name: <c>@</c> is the origin, and a name without a trailing dot is relative to the origin.
    /// </summary>
    private static DnsName Name(string token, DnsName? origin)
    {
        if (token == "@")
        {
            return origin ?? throw new FormatException("'@' without an origin.");
        }

        var name = DnsName.Parse(token);
        if (token.EndsWith('.') || origin is null)
        {
            return name;
        }

        return DnsName.FromLabels(name.Labels.Concat(origin.Labels));
    }

    /// <summary>
    /// Encodes the record data of <paramref name="type"/> from its zone-file fields <paramref name="f"/>.
    /// </summary>
    private static byte[] Rdata(int type, List<string> f, DnsName? origin)
    {
        var data = new List<byte>();
        void U8(int v) => data.Add((byte)v);
        void U16(int v)
        {
            data.Add((byte)(v >> 8));
            data.Add((byte)v);
        }

        void U32(uint v)
        {
            Span<byte> b = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(b, v);
            data.AddRange(b.ToArray());
        }

        void N(string token) => data.AddRange(Name(token, origin).ToWire());
        int I(string token) => int.Parse(token, CultureInfo.InvariantCulture);
        string Rest(int from) => string.Concat(f.Skip(from));

        switch (type)
        {
            case RrType.A or RrType.AAAA:
                data.AddRange(IPAddress.Parse(f[0]).GetAddressBytes());
                break;
            case RrType.NS or RrType.CNAME or RrType.DNAME or RrType.PTR:
                N(f[0]);
                break;
            case RrType.MX:
                U16(I(f[0]));
                N(f[1]);
                break;
            case RrType.SOA:
                N(f[0]);
                N(f[1]);
                foreach (var value in f.Skip(2).Take(5))
                {
                    U32(uint.Parse(value, CultureInfo.InvariantCulture));
                }

                break;
            case RrType.TXT or 13: // TXT, HINFO
                foreach (var s in f)
                {
                    var bytes = Encoding.ASCII.GetBytes(s.Trim('"'));
                    U8(bytes.Length);
                    data.AddRange(bytes);
                }

                break;
            case RrType.DNSKEY or RrType.CDNSKEY:
                U16(I(f[0]));
                U8(I(f[1]));
                U8(I(f[2]));
                data.AddRange(Convert.FromBase64String(Rest(3)));
                break;
            case RrType.DS or RrType.CDS:
                U16(I(f[0]));
                U8(I(f[1]));
                U8(I(f[2]));
                data.AddRange(Convert.FromHexString(Rest(3)));
                break;
            case RrType.RRSIG:
                U16(RrType.Parse(f[0]) ?? throw new FormatException(f[0]));
                U8(I(f[1]));
                U8(I(f[2]));
                U32(uint.Parse(f[3], CultureInfo.InvariantCulture));
                U32(Time(f[4]));
                U32(Time(f[5]));
                U16(I(f[6]));
                data.AddRange(Name(f[7], origin).ToWire());
                data.AddRange(Convert.FromBase64String(Rest(8)));
                break;
            case RrType.NSEC:
                N(f[0]);
                data.AddRange(TypeBitmap.Encode(f.Skip(1).Select(t => RrType.Parse(t) ?? throw new FormatException(t))));
                break;
            case RrType.NSEC3:
                U8(I(f[0]));
                U8(I(f[1]));
                U16(I(f[2]));
                Salt(f[3]);
                var next = Base32Hex.Decode(f[4]) ?? throw new FormatException(f[4]);
                U8(next.Length);
                data.AddRange(next);
                data.AddRange(TypeBitmap.Encode(f.Skip(5).Select(t => RrType.Parse(t) ?? throw new FormatException(t))));
                break;
            case RrType.NSEC3PARAM:
                U8(I(f[0]));
                U8(I(f[1]));
                U16(I(f[2]));
                Salt(f[3]);
                break;
            case RrType.TLSA:
                U8(I(f[0]));
                U8(I(f[1]));
                U8(I(f[2]));
                data.AddRange(Convert.FromHexString(Rest(3)));
                break;
            case RrType.CAA:
                U8(I(f[0]));
                U8(f[1].Length);
                data.AddRange(Encoding.ASCII.GetBytes(f[1]));
                data.AddRange(Encoding.ASCII.GetBytes(f[2].Trim('"')));
                break;
            default:
                throw new FormatException($"ZoneText can't parse {RrType.Name(type)} records.");
        }

        return data.ToArray();

        // An NSEC3 salt: its length, then the hex value; "-" means no salt.
        void Salt(string salt)
        {
            var bytes = salt == "-" ? [] : Convert.FromHexString(salt);
            U8(bytes.Length);
            data.AddRange(bytes);
        }
    }

    /// <summary>Parses an RRSIG time field: YYYYMMDDHHmmSS in UTC, or seconds since 1970.</summary>
    private static uint Time(string token) =>
        token.Length == 14
            ? SerialTime.FromDate(DateTimeOffset.ParseExact(token, "yyyyMMddHHmmss", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal))
            : uint.Parse(token, CultureInfo.InvariantCulture);

    /// <summary>
    /// Splits text into logical lines, with comments removed and the lines inside parentheses joined, each with whether
    /// it starts with white space (the owner is omitted).
    /// </summary>
    private static IEnumerable<(string Line, bool StartsWithSpace)> Logical(string text)
    {
        var builder = new StringBuilder();
        var depth = 0;
        var startsWithSpace = false;
        foreach (var raw in text.Replace("\r", string.Empty, StringComparison.Ordinal).Split('\n'))
        {
            var line = StripComment(raw);
            if (depth == 0)
            {
                if (line.Trim().Length == 0)
                {
                    continue;
                }

                startsWithSpace = char.IsWhiteSpace(line[0]);
                builder.Clear();
            }

            foreach (var c in line)
            {
                if (c == '(')
                {
                    depth++;
                    builder.Append(' ');
                }
                else if (c == ')')
                {
                    depth--;
                    builder.Append(' ');
                }
                else
                {
                    builder.Append(c);
                }
            }

            builder.Append(' ');
            if (depth == 0)
            {
                yield return (builder.ToString(), startsWithSpace);
            }
        }
    }

    /// <summary>Removes the comment, from a semicolon outside quotes, from a line.</summary>
    private static string StripComment(string line)
    {
        var quoted = false;
        for (var i = 0; i < line.Length; i++)
        {
            if (line[i] == '"')
            {
                quoted = !quoted;
            }
            else if (line[i] == ';' && !quoted)
            {
                return line[..i];
            }
        }

        return line;
    }

    /// <summary>Splits a line at white space outside quotes; quoted strings keep their quotes.</summary>
    private static List<string> Tokenize(string line)
    {
        var tokens = new List<string>();
        var current = new StringBuilder();
        var quoted = false;
        foreach (var c in line)
        {
            if (c == '"')
            {
                quoted = !quoted;
                current.Append(c);
            }
            else if (char.IsWhiteSpace(c) && !quoted)
            {
                if (current.Length > 0)
                {
                    tokens.Add(current.ToString());
                    current.Clear();
                }
            }
            else
            {
                current.Append(c);
            }
        }

        if (current.Length > 0)
        {
            tokens.Add(current.ToString());
        }

        return tokens;
    }
}
