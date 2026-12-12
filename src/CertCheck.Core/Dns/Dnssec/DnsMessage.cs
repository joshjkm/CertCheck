using System.Buffers.Binary;

namespace CertCheck.Core.Dns.Dnssec;

/// <summary>
/// A DNS message (RFC 1035 §4) with EDNS (RFC 6891). Decoding keeps every record's data as sent, apart from expanding
/// compressed names (see <see cref="WireRecord"/>).
/// </summary>
public sealed class DnsMessage
{
    /// <summary>
    /// The EDNS UDP payload size advertised by default, in bytes (small enough to avoid IP fragmentation).
    /// </summary>
    public const int DefaultUdpSize = 1232;

    /// <summary>Gets the message ID that pairs a response with its query.</summary>
    public int Id { get; init; }
    /// <summary>Gets a value indicating whether the message is a response (QR flag).</summary>
    public bool IsResponse { get; init; }
    /// <summary>Gets the operation code (0 for a standard query).</summary>
    public int Opcode { get; init; }

    /// <summary>
    /// Gets a value indicating whether the answer comes from a server authoritative for the zone (AA flag).
    /// </summary>
    public bool Authoritative { get; init; }

    /// <summary>
    /// Gets a value indicating whether the message was cut short (TC flag); the client then retries over TCP.
    /// </summary>
    public bool Truncated { get; init; }

    /// <summary>Gets a value indicating whether the query asks the server to resolve the name (RD flag).</summary>
    public bool RecursionDesired { get; init; }
    /// <summary>Gets a value indicating whether the server offers recursion (RA flag).</summary>
    public bool RecursionAvailable { get; init; }

    /// <summary>
    /// Gets a value indicating whether the resolver says it validated the answer with DNSSEC (AD flag).
    /// </summary>
    public bool AuthenticData { get; init; }

    /// <summary>
    /// Gets a value indicating whether checking is disabled (CD flag); in a query it asks for the data even if it fails
    /// validation.
    /// </summary>
    public bool CheckingDisabled { get; init; }

    /// <summary>Gets the response code, including the EDNS extended bits.</summary>
    public int Rcode { get; init; }

    /// <summary>Gets the name in the question section.</summary>
    public DnsName QuestionName { get; init; } = DnsName.Root;
    /// <summary>Gets the record type in the question section.</summary>
    public int QuestionType { get; init; }
    /// <summary>Gets the class in the question section (1, IN, by default).</summary>
    public int QuestionClass { get; init; } = 1;

    /// <summary>Gets the records of the answer section.</summary>
    public IReadOnlyList<WireRecord> Answer { get; init; } = [];
    /// <summary>Gets the records of the authority section.</summary>
    public IReadOnlyList<WireRecord> Authority { get; init; } = [];

    /// <summary>Gets the records of the additional section, without the OPT record.</summary>
    public IReadOnlyList<WireRecord> Additional { get; init; } = [];

    /// <summary>Gets a value indicating whether the message carries an EDNS OPT record.</summary>
    public bool HasEdns { get; init; }
    /// <summary>Gets the EDNS UDP payload size: the largest response the sender accepts over UDP, in bytes.</summary>
    public int EdnsUdpSize { get; init; } = DefaultUdpSize;

    /// <summary>
    /// Gets a value indicating whether the EDNS DO flag is set: DNSSEC records wanted (in a query) or understood (in a
    /// response).
    /// </summary>
    public bool DnssecOk { get; init; }

    /// <summary>Encodes a query for one name and type, with EDNS.</summary>
    /// <param name="id">The message ID.</param>
    /// <param name="name">The name to ask about.</param>
    /// <param name="type">The record type to ask for.</param>
    /// <param name="recursion">Whether to set RD, asking the server to resolve the name.</param>
    /// <param name="checkingDisabled">Whether to set CD, asking for the data even if it fails validation.</param>
    /// <param name="dnssecOk">Whether to set the EDNS DO flag, asking for DNSSEC records.</param>
    /// <param name="udpSize">The EDNS UDP payload size to advertise, in bytes.</param>
    /// <returns>The query in wire format.</returns>
    public static byte[] EncodeQuery(int id, DnsName name, int type, bool recursion, bool checkingDisabled, bool dnssecOk, int udpSize = DefaultUdpSize) =>
        Encode(new DnsMessage
        {
            Id = id,
            RecursionDesired = recursion,
            CheckingDisabled = checkingDisabled,
            QuestionName = name,
            QuestionType = type,
            HasEdns = true,
            EdnsUdpSize = udpSize,
            DnssecOk = dnssecOk,
        });

    /// <summary>
    /// Encodes a message in wire format, without name compression, with one question and, when it has EDNS, an OPT
    /// record at the end of the additional section.
    /// </summary>
    /// <param name="message">The message to encode.</param>
    /// <returns>The message in wire format.</returns>
    public static byte[] Encode(DnsMessage message)
    {
        var output = new List<byte>(512);
        var flags = (message.IsResponse ? 0x8000 : 0) | ((message.Opcode & 0xF) << 11) | (message.Authoritative ? 0x0400 : 0) |
                    (message.Truncated ? 0x0200 : 0) | (message.RecursionDesired ? 0x0100 : 0) | (message.RecursionAvailable ? 0x0080 : 0) |
                    (message.AuthenticData ? 0x0020 : 0) | (message.CheckingDisabled ? 0x0010 : 0) | (message.Rcode & 0xF);
        AddUInt16(output, message.Id);
        AddUInt16(output, flags);
        AddUInt16(output, 1);
        AddUInt16(output, message.Answer.Count);
        AddUInt16(output, message.Authority.Count);
        AddUInt16(output, message.Additional.Count + (message.HasEdns ? 1 : 0));
        output.AddRange(message.QuestionName.ToWire());
        AddUInt16(output, message.QuestionType);
        AddUInt16(output, message.QuestionClass);
        foreach (var record in message.Answer.Concat(message.Authority).Concat(message.Additional))
        {
            output.AddRange(record.Owner.ToWire());
            AddUInt16(output, record.Type);
            AddUInt16(output, record.Class);
            AddUInt32(output, record.Ttl);
            AddUInt16(output, record.Rdata.Length);
            output.AddRange(record.Rdata);
        }

        if (message.HasEdns)
        {
            output.Add(0);
            AddUInt16(output, RrType.OPT);
            AddUInt16(output, message.EdnsUdpSize);
            AddUInt32(output, ((uint)((message.Rcode >> 4) & 0xFF) << 24) | (message.DnssecOk ? 0x8000u : 0u));
            AddUInt16(output, 0);
        }

        return output.ToArray();
    }

    /// <summary>Decodes a message in wire format.</summary>
    /// <remarks>
    /// Only the first question is kept. The OPT record is taken out of the additional section into the EDNS properties,
    /// and compressed names inside record data are expanded.
    /// </remarks>
    /// <param name="data">The message as received.</param>
    /// <returns>The decoded message.</returns>
    /// <exception cref="FormatException">The message is malformed.</exception>
    public static DnsMessage Decode(ReadOnlySpan<byte> data)
    {
        if (data.Length < 12)
        {
            throw new FormatException("The DNS message is shorter than its header.");
        }

        var id = BinaryPrimitives.ReadUInt16BigEndian(data);
        var flags = BinaryPrimitives.ReadUInt16BigEndian(data[2..]);
        var questions = BinaryPrimitives.ReadUInt16BigEndian(data[4..]);
        var counts = new[] { BinaryPrimitives.ReadUInt16BigEndian(data[6..]), BinaryPrimitives.ReadUInt16BigEndian(data[8..]), BinaryPrimitives.ReadUInt16BigEndian(data[10..]) };
        var position = 12;
        var questionName = DnsName.Root;
        var questionType = 0;
        var questionClass = 1;
        for (var i = 0; i < questions; i++)
        {
            var name = ReadName(data, ref position);
            Need(data, position, 4);
            if (i == 0)
            {
                (questionName, questionType, questionClass) = (name, BinaryPrimitives.ReadUInt16BigEndian(data[position..]), BinaryPrimitives.ReadUInt16BigEndian(data[(position + 2)..]));
            }

            position += 4;
        }

        var sections = new List<WireRecord>[3];
        var hasEdns = false;
        var udpSize = 512;
        var dnssecOk = false;
        var extendedRcode = 0;
        for (var s = 0; s < 3; s++)
        {
            // The header's count isn't trusted for the list capacity: a record takes at least 11 bytes (a root owner
            // name and the fixed fields).
            sections[s] = new List<WireRecord>(Math.Min(counts[s], (data.Length - position) / 11));
            for (var i = 0; i < counts[s]; i++)
            {
                var owner = ReadName(data, ref position);
                Need(data, position, 10);
                var type = BinaryPrimitives.ReadUInt16BigEndian(data[position..]);
                var @class = BinaryPrimitives.ReadUInt16BigEndian(data[(position + 2)..]);
                var ttl = BinaryPrimitives.ReadUInt32BigEndian(data[(position + 4)..]);
                var length = BinaryPrimitives.ReadUInt16BigEndian(data[(position + 8)..]);
                position += 10;
                Need(data, position, length);
                if (s == 2 && type == RrType.OPT)
                {
                    hasEdns = true;
                    udpSize = @class;
                    extendedRcode = (int)(ttl >> 24);
                    dnssecOk = (ttl & 0x8000) != 0;
                    position += length;
                    continue;
                }

                var rdata = RdataLayout.HasNames(type)
                    ? RdataLayout.Expand(type, data, position, length, ReadName)
                    : data.Slice(position, length).ToArray();
                position += length;
                sections[s].Add(new WireRecord(owner, type, @class, ttl, rdata));
            }
        }

        return new DnsMessage
        {
            Id = id,
            IsResponse = (flags & 0x8000) != 0,
            Opcode = (flags >> 11) & 0xF,
            Authoritative = (flags & 0x0400) != 0,
            Truncated = (flags & 0x0200) != 0,
            RecursionDesired = (flags & 0x0100) != 0,
            RecursionAvailable = (flags & 0x0080) != 0,
            AuthenticData = (flags & 0x0020) != 0,
            CheckingDisabled = (flags & 0x0010) != 0,
            Rcode = (extendedRcode << 4) | (flags & 0xF),
            QuestionName = questionName,
            QuestionType = questionType,
            QuestionClass = questionClass,
            Answer = sections[0],
            Authority = sections[1],
            Additional = sections[2],
            HasEdns = hasEdns,
            EdnsUdpSize = udpSize,
            DnssecOk = dnssecOk,
        };
    }

    /// <summary>
    /// Reads a name that may use compression pointers, and moves <paramref name="position"/> past it in the message.
    /// Pointers must point backwards, which rules out loops.
    /// </summary>
    private static DnsName ReadName(ReadOnlySpan<byte> data, ref int position)
    {
        var labels = new List<byte[]>();
        var cursor = position;
        var jumped = false;
        var wireLength = 1;
        while (true)
        {
            Need(data, cursor, 1);
            var length = data[cursor];
            if ((length & 0xC0) == 0xC0)
            {
                Need(data, cursor, 2);
                var target = ((length & 0x3F) << 8) | data[cursor + 1];
                if (target >= cursor)
                {
                    throw new FormatException("A compression pointer in the DNS message points forward.");
                }

                if (!jumped)
                {
                    position = cursor + 2;
                    jumped = true;
                }

                cursor = target;
                continue;
            }

            if ((length & 0xC0) != 0)
            {
                throw new FormatException("The DNS message uses an unknown label type.");
            }

            cursor++;
            if (length == 0)
            {
                break;
            }

            Need(data, cursor, length);
            wireLength += length + 1;
            if (wireLength > DnsName.MaxWireLength)
            {
                throw new FormatException("A name in the DNS message is longer than 255 bytes.");
            }

            labels.Add(data.Slice(cursor, length).ToArray());
            cursor += length;
        }

        if (!jumped)
        {
            position = cursor;
        }

        return DnsName.FromLabels(labels);
    }

    /// <summary>
    /// Throws a <see cref="FormatException"/> unless <paramref name="count"/> bytes are left at
    /// <paramref name="position"/>.
    /// </summary>
    private static void Need(ReadOnlySpan<byte> data, int position, int count)
    {
        if (position < 0 || position + count > data.Length)
        {
            throw new FormatException("The DNS message ends early.");
        }
    }

    /// <summary>Appends a 16-bit value in network byte order.</summary>
    private static void AddUInt16(List<byte> output, int value)
    {
        output.Add((byte)(value >> 8));
        output.Add((byte)value);
    }

    /// <summary>Appends a 32-bit value in network byte order.</summary>
    private static void AddUInt32(List<byte> output, uint value)
    {
        output.Add((byte)(value >> 24));
        output.Add((byte)(value >> 16));
        output.Add((byte)(value >> 8));
        output.Add((byte)value);
    }
}
