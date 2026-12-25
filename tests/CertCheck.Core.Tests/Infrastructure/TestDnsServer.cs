using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using CertCheck.Core.Dns;
using CertCheck.Core.Dns.Dnssec;

namespace CertCheck.Core.Tests.Infrastructure;

/// <summary>A record in a <see cref="TestZone"/>.</summary>
/// <param name="Name">The owner name, lowercase and without the trailing dot.</param>
/// <param name="Type">The record type.</param>
/// <param name="Rdata">The record data in wire format.</param>
/// <param name="Ttl">The TTL in seconds.</param>
public sealed record TestRecord(string Name, DnsRecordType Type, byte[] Rdata, int Ttl = 300);

/// <summary>
/// An in-memory zone for <see cref="TestDnsServer"/>, answered like a recursive resolver would: CNAMEs are followed and
/// included in the answer, names that don't exist get NXDOMAIN, and names without the requested type an empty NOERROR.
/// </summary>
public sealed class TestZone
{
    private readonly ConcurrentDictionary<string, List<TestRecord>> _records = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Response codes that replace the answer, by name.</summary>
    private readonly ConcurrentDictionary<string, int> _rcodes = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Returns the lookup key of a name: lowercase and without the trailing dot.</summary>
    private static string Key(string name) => name.TrimEnd('.').ToLowerInvariant();

    /// <summary>Adds a record.</summary>
    /// <param name="name">The owner name.</param>
    /// <param name="type">The record type.</param>
    /// <param name="rdata">The record data in wire format.</param>
    /// <param name="ttl">The TTL in seconds.</param>
    /// <returns>This zone, so calls can be chained.</returns>
    public TestZone Add(string name, DnsRecordType type, byte[] rdata, int ttl = 300)
    {
        _records.GetOrAdd(Key(name), _ => []).Add(new TestRecord(Key(name), type, rdata, ttl));
        return this;
    }

    /// <summary>Adds an A record.</summary>
    /// <param name="name">The owner name.</param>
    /// <param name="address">The IPv4 address.</param>
    /// <returns>This zone, so calls can be chained.</returns>
    public TestZone A(string name, string address) => Add(name, DnsRecordType.A, IPAddress.Parse(address).GetAddressBytes());

    /// <summary>Adds an AAAA record.</summary>
    /// <param name="name">The owner name.</param>
    /// <param name="address">The IPv6 address.</param>
    /// <returns>This zone, so calls can be chained.</returns>
    public TestZone Aaaa(string name, string address) => Add(name, DnsRecordType.AAAA, IPAddress.Parse(address).GetAddressBytes());

    /// <summary>Adds a CNAME record.</summary>
    /// <param name="name">The owner name.</param>
    /// <param name="target">The canonical name it points to.</param>
    /// <returns>This zone, so calls can be chained.</returns>
    public TestZone Cname(string name, string target) => Add(name, DnsRecordType.CNAME, EncodeName(target));

    /// <summary>Adds an NS record.</summary>
    /// <param name="name">The owner name.</param>
    /// <param name="target">The name server.</param>
    /// <returns>This zone, so calls can be chained.</returns>
    public TestZone Ns(string name, string target) => Add(name, DnsRecordType.NS, EncodeName(target));

    /// <summary>Adds a PTR record.</summary>
    /// <param name="name">The owner name, e.g. a name under in-addr.arpa.</param>
    /// <param name="target">The name it points to.</param>
    /// <returns>This zone, so calls can be chained.</returns>
    public TestZone Ptr(string name, string target) => Add(name, DnsRecordType.PTR, EncodeName(target));

    /// <summary>Adds an MX record.</summary>
    /// <param name="name">The owner name.</param>
    /// <param name="preference">The preference; lower is tried first.</param>
    /// <param name="exchange">The mail server.</param>
    /// <returns>This zone, so calls can be chained.</returns>
    public TestZone Mx(string name, int preference, string exchange)
    {
        var data = new List<byte> { (byte)(preference >> 8), (byte)preference };
        data.AddRange(EncodeName(exchange));
        return Add(name, DnsRecordType.MX, data.ToArray());
    }

    /// <summary>
    /// Adds a TXT record; long text is split into strings of at most 255 bytes in UTF-8, as DNS providers do.
    /// </summary>
    /// <param name="name">The owner name.</param>
    /// <param name="text">The text.</param>
    /// <returns>This zone, so calls can be chained.</returns>
    public TestZone Txt(string name, string text) => TxtStrings(name, Split(text));

    /// <summary>Adds a TXT record made of exactly these character strings.</summary>
    /// <param name="name">The owner name.</param>
    /// <param name="strings">The character strings, each at most 255 bytes in UTF-8.</param>
    /// <returns>This zone, so calls can be chained.</returns>
    public TestZone TxtStrings(string name, params string[] strings)
    {
        var data = new List<byte>();
        foreach (var s in strings)
        {
            var bytes = Encoding.UTF8.GetBytes(s);
            data.Add((byte)bytes.Length);
            data.AddRange(bytes);
        }

        return Add(name, DnsRecordType.TXT, data.ToArray());
    }

    /// <summary>Adds an SOA record with refresh 7200, retry 3600, expire 1209600 and minimum 300.</summary>
    /// <param name="name">The zone apex.</param>
    /// <param name="mname">The primary name server.</param>
    /// <param name="rname">The responsible mailbox, as a domain name.</param>
    /// <param name="serial">The serial number.</param>
    /// <returns>This zone, so calls can be chained.</returns>
    public TestZone Soa(string name, string mname, string rname, uint serial = 2026111801)
    {
        var data = new List<byte>();
        data.AddRange(EncodeName(mname));
        data.AddRange(EncodeName(rname));
        foreach (var value in new[] { serial, 7200u, 3600u, 1209600u, 300u })
        {
            data.AddRange([(byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value]);
        }

        return Add(name, DnsRecordType.SOA, data.ToArray());
    }

    /// <summary>Adds a CAA record.</summary>
    /// <param name="name">The owner name.</param>
    /// <param name="flags">The flags, e.g. 128 for critical.</param>
    /// <param name="tag">The property tag, e.g. <c>issue</c>.</param>
    /// <param name="value">The property value.</param>
    /// <returns>This zone, so calls can be chained.</returns>
    public TestZone Caa(string name, int flags, string tag, string value)
    {
        var data = new List<byte> { (byte)flags, (byte)tag.Length };
        data.AddRange(Encoding.ASCII.GetBytes(tag));
        data.AddRange(Encoding.ASCII.GetBytes(value));
        return Add(name, DnsRecordType.CAA, data.ToArray());
    }

    /// <summary>Answers every query for <paramref name="name"/> with <paramref name="rcode"/>.</summary>
    /// <param name="name">The name.</param>
    /// <param name="rcode">The response code, e.g. 2 for SERVFAIL.</param>
    /// <returns>This zone, so calls can be chained.</returns>
    public TestZone Fail(string name, int rcode)
    {
        _rcodes[Key(name)] = rcode;
        return this;
    }

    /// <summary>Removes the records of <paramref name="type"/> at <paramref name="name"/>.</summary>
    /// <param name="name">The owner name.</param>
    /// <param name="type">The record type.</param>
    public void Remove(string name, DnsRecordType type)
    {
        if (_records.TryGetValue(Key(name), out var list))
        {
            list.RemoveAll(r => r.Type == type);
        }
    }

    /// <summary>Resolves a query as a recursive resolver would, following up to 10 CNAMEs.</summary>
    /// <param name="name">The queried name.</param>
    /// <param name="type">The queried type, or ANY for every type.</param>
    /// <returns>
    /// The response code (SERVFAIL after too many CNAMEs) and the answers, including any CNAME chain.
    /// </returns>
    public (int Rcode, List<TestRecord> Answers) Resolve(string name, DnsRecordType type)
    {
        var answers = new List<TestRecord>();
        var current = Key(name);
        for (var depth = 0; depth < 10; depth++)
        {
            if (_rcodes.TryGetValue(current, out var rcode))
            {
                return (rcode, answers);
            }

            if (!_records.TryGetValue(current, out var records) || records.Count == 0)
            {
                // A name that only has records below it (an "empty non-terminal") exists. After a CNAME, the code is about
                // the target (RFC 6604).
                var exists = _records.Keys.Any(k => k.EndsWith("." + current, StringComparison.Ordinal));
                return (exists ? 0 : 3, answers);
            }

            var matching = records.Where(r => r.Type == type || type == DnsRecordType.ANY).ToList();
            if (matching.Count > 0 || type == DnsRecordType.CNAME)
            {
                answers.AddRange(matching);
                return (0, answers);
            }

            var cname = records.FirstOrDefault(r => r.Type == DnsRecordType.CNAME);
            if (cname is null)
            {
                return (0, answers);
            }

            answers.Add(cname);
            current = Key(DecodeName(cname.Rdata));
        }

        return (2, answers);
    }

    /// <summary>Encodes a name in uncompressed wire format.</summary>
    /// <param name="name">The name, with or without the trailing dot.</param>
    /// <returns>Each label with its length byte, then the root label.</returns>
    public static byte[] EncodeName(string name)
    {
        var data = new List<byte>();
        foreach (var label in name.TrimEnd('.').Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            data.Add((byte)bytes.Length);
            data.AddRange(bytes);
        }

        data.Add(0);
        return data.ToArray();
    }

    /// <summary>Decodes an uncompressed wire-format name, without the trailing dot.</summary>
    private static string DecodeName(byte[] data)
    {
        var labels = new List<string>();
        var i = 0;
        while (i < data.Length && data[i] != 0)
        {
            labels.Add(Encoding.ASCII.GetString(data, i + 1, data[i]));
            i += data[i] + 1;
        }

        return string.Join('.', labels);
    }

    /// <summary>
    /// Splits text into strings of at most 255 bytes in UTF-8, the limit of a DNS character string, without splitting a
    /// character; empty text gives one empty string.
    /// </summary>
    private static string[] Split(string text)
    {
        var parts = new List<string>();
        var current = new StringBuilder();
        var length = 0;
        foreach (var rune in text.EnumerateRunes())
        {
            if (length + rune.Utf8SequenceLength > 255)
            {
                parts.Add(current.ToString());
                current.Clear();
                length = 0;
            }

            current.Append(rune.ToString());
            length += rune.Utf8SequenceLength;
        }

        if (current.Length > 0 || parts.Count == 0)
        {
            parts.Add(current.ToString());
        }

        return parts.ToArray();
    }
}

/// <summary>
/// A DNS server on 127.0.0.1 (UDP and TCP on the same port) that answers from a <see cref="TestZone"/> or a
/// <see cref="Handler"/>. Used to test the real DNS client end to end.
/// </summary>
public sealed class TestDnsServer : IDisposable
{
    private readonly UdpClient _udp;
    private readonly TcpListener _tcp;
    private readonly CancellationTokenSource _stop = new();

    /// <summary>The first port of the IANA dynamic (private) port range.</summary>
    private const int DynamicPortStart = 49152;
    /// <summary>The last port of the IANA dynamic (private) port range.</summary>
    private const int DynamicPortEnd = 65535;

    /// <summary>
    /// Initializes a new instance of the <see cref="TestDnsServer"/> class, listening for UDP and TCP on one random
    /// free port.
    /// </summary>
    /// <param name="zone">The zone to answer from (default: a new, empty zone).</param>
    public TestDnsServer(TestZone? zone = null)
    {
        Zone = zone ?? new TestZone();

        // Bind UDP and TCP to the same free port. The port is chosen at random on every attempt: asking the OS for
        // port 0 is not enough, because Windows hands out UDP ports sequentially and reserves ranges for TCP only
        // (Hyper-V / WinNAT / Docker, see "netsh interface ipv4 show excludedportrange protocol=tcp"), so every
        // retry would land in the same excluded block and fail with WSAEACCES.
        for (var attempt = 0; ; attempt++)
        {
            var port = Random.Shared.Next(DynamicPortStart, DynamicPortEnd + 1);
            UdpClient? udp = null;
            try
            {
                udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
                var tcp = new TcpListener(IPAddress.Loopback, port);
                tcp.Start();
                _udp = udp;
                _tcp = tcp;
                break;
            }
            catch (SocketException) when (attempt < 200)
            {
                udp?.Dispose();
            }
        }

        ServerThread.Start("TestDnsServer UDP", UdpLoop);
        ServerThread.Start("TestDnsServer TCP accept", TcpLoop);
    }

    /// <summary>Gets the zone the server answers from.</summary>
    public TestZone Zone { get; }

    /// <summary>Gets the port the server listens on, for UDP and TCP.</summary>
    public int Port => ((IPEndPoint)_udp.Client.LocalEndPoint!).Port;

    /// <summary>Gets the server as typed in CertCheck, e.g. <c>127.0.0.1:53123</c>.</summary>
    public string Address => $"127.0.0.1:{Port}";

    /// <summary>
    /// Gets or sets a value indicating whether zone answers have the AA flag (default true: the test server is
    /// authoritative for everything).
    /// </summary>
    public bool Authoritative { get; set; } = true;

    /// <summary>Gets or sets a value indicating whether zone answers have the RA flag.</summary>
    public bool RecursionAvailable { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether every query is answered with REFUSED when there is no
    /// <see cref="Handler"/>.
    /// </summary>
    public bool Refuse { get; set; }

    /// <summary>Gets or sets a value indicating whether the server never answers, like an unreachable one.</summary>
    public bool Silent { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether UDP queries get an empty truncated (TC) response, so the client retries
    /// over TCP.
    /// </summary>
    public bool TruncateUdp { get; set; }

    /// <summary>
    /// Gets or sets the length UDP responses are cut to, wherever that falls, with the truncated (TC) flag set, as some
    /// servers do; null sends them whole.
    /// </summary>
    public int? CutUdpAt { get; set; }

    /// <summary>
    /// Gets or sets a function that answers instead of the zone (for the DNSSEC tests): it gets the decoded query and
    /// returns the response, or null for no answer. Over UDP, a response larger than the query's EDNS buffer size (512
    /// bytes without EDNS) is sent truncated: TC set and no records.
    /// </summary>
    public Func<DnsMessage, DnsMessage?>? Handler { get; set; }

    /// <summary>
    /// Gets the queries decoded for <see cref="Handler"/>, in order, with their transport (<c>udp</c> or <c>tcp</c>).
    /// </summary>
    public ConcurrentQueue<(string Transport, DnsMessage Query)> Received { get; } = new();

    /// <summary>Gets or sets a value indicating whether TCP queries get no answer: the connection is closed.</summary>
    public bool NoTcp { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether TCP queries are read but never answered, like a firewall that drops DNS
    /// over TCP.
    /// </summary>
    public bool StallTcp { get; set; }

    /// <summary>Gets every query received, in order, as its transport, name and type.</summary>
    public ConcurrentQueue<(string Transport, string Name, DnsRecordType Type)> Queries { get; } = new();

    /// <summary>Counts the queries received for <paramref name="name"/> and <paramref name="type"/>.</summary>
    /// <param name="name">The queried name, without the trailing dot.</param>
    /// <param name="type">The queried type.</param>
    /// <returns>The number of such queries, over UDP and TCP.</returns>
    public int QueryCount(string name, DnsRecordType type) =>
        Queries.Count(q => string.Equals(q.Name, name, StringComparison.OrdinalIgnoreCase) && q.Type == type);

    /// <summary>
    /// Answers UDP queries until the server stops (<see cref="Dispose"/> closes the socket, which ends the wait), on a
    /// thread of its own (see <see cref="ServerThread"/>).
    /// </summary>
    private void UdpLoop()
    {
        while (!_stop.IsCancellationRequested)
        {
            byte[] query;
            var client = new IPEndPoint(IPAddress.Any, 0);
            try
            {
                query = _udp.Receive(ref client);
            }
            catch (Exception)
            {
                return;
            }

            var response = Answer(query, "udp");
            if (response is not null)
            {
                if (CutUdpAt is { } length && response.Length > length)
                {
                    response = response[..length];
                    response[2] |= 0x02;
                }

                try
                {
                    _udp.Send(response, response.Length, client);
                }
                catch (Exception)
                {
                    // The client went away.
                }
            }
        }
    }

    /// <summary>
    /// Accepts TCP connections until the server stops (<see cref="Dispose"/> stops the listener, which ends the wait),
    /// serving each on its own thread (see <see cref="ServerThread"/>).
    /// </summary>
    private void TcpLoop()
    {
        while (!_stop.IsCancellationRequested)
        {
            Socket socket;
            try
            {
                socket = _tcp.AcceptSocket();
            }
            catch (Exception)
            {
                return;
            }

            ServerThread.Start("TestDnsServer TCP connection", () => ServeTcp(socket));
        }
    }

    /// <summary>Answers the length-prefixed queries on one TCP connection until it closes or the server stops.</summary>
    private void ServeTcp(Socket socket)
    {
        using (socket)
        {
            try
            {
                // Stopping the server closes the connection, which ends a read in progress.
                using var closeOnStop = _stop.Token.Register(socket.Dispose);
                using var stream = new NetworkStream(socket);
                var lengthBytes = new byte[2];
                while (true)
                {
                    stream.ReadExactly(lengthBytes);
                    var query = new byte[BinaryPrimitives.ReadUInt16BigEndian(lengthBytes)];
                    stream.ReadExactly(query);
                    if (StallTcp)
                    {
                        _stop.Token.WaitHandle.WaitOne();
                        return;
                    }

                    var response = Answer(query, "tcp");
                    if (response is null)
                    {
                        return;
                    }

                    var framed = new byte[response.Length + 2];
                    BinaryPrimitives.WriteUInt16BigEndian(framed, (ushort)response.Length);
                    response.CopyTo(framed, 2);
                    stream.Write(framed);
                }
            }
            catch (Exception)
            {
                // The connection closed.
            }
        }
    }

    /// <summary>
    /// Answers one wire-format query, from <see cref="Handler"/> or the zone; returns null for no answer.
    /// </summary>
    private byte[]? Answer(byte[] query, string transport)
    {
        if (Silent || query.Length < 12 || (NoTcp && transport == "tcp"))
        {
            return null;
        }

        if (Handler is { } handler)
        {
            return Handle(handler, query, transport);
        }

        // Header, then the question: name labels, type, class.
        var offset = 12;
        var labels = new List<string>();
        while (offset < query.Length && query[offset] != 0)
        {
            labels.Add(Encoding.ASCII.GetString(query, offset + 1, query[offset]));
            offset += query[offset] + 1;
        }

        offset++;
        var type = (DnsRecordType)BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(offset));
        var questionEnd = offset + 4;
        var name = string.Join('.', labels);
        Queries.Enqueue((transport, name, type));

        var rd = (query[2] & 0x01) != 0;
        int rcode;
        List<TestRecord> answers;
        if (Refuse)
        {
            (rcode, answers) = (5, []);
        }
        else
        {
            (rcode, answers) = Zone.Resolve(name, type);
        }

        var truncated = transport == "udp" && TruncateUdp;
        if (truncated)
        {
            answers = [];
        }

        var message = new List<byte>();
        message.AddRange(query.AsSpan(0, 2).ToArray()); // id
        var flags = 0x8000 | (Authoritative ? 0x0400 : 0) | (truncated ? 0x0200 : 0) | (rd ? 0x0100 : 0) | (RecursionAvailable ? 0x0080 : 0) | rcode;
        message.AddRange([(byte)(flags >> 8), (byte)flags]);
        message.AddRange([0, 1, (byte)(answers.Count >> 8), (byte)answers.Count, 0, 0, 0, 0]);
        message.AddRange(query.AsSpan(12, questionEnd - 12).ToArray());
        foreach (var record in answers)
        {
            message.AddRange(TestZone.EncodeName(record.Name));
            message.AddRange([(byte)((int)record.Type >> 8), (byte)record.Type, 0, 1]);
            message.AddRange([(byte)(record.Ttl >> 24), (byte)(record.Ttl >> 16), (byte)(record.Ttl >> 8), (byte)record.Ttl]);
            message.AddRange([(byte)(record.Rdata.Length >> 8), (byte)record.Rdata.Length]);
            message.AddRange(record.Rdata);
        }

        return message.ToArray();
    }

    /// <summary>
    /// Answers a query with <paramref name="handler"/>, truncating a UDP response that doesn't fit the client's buffer.
    /// </summary>
    private byte[]? Handle(Func<DnsMessage, DnsMessage?> handler, byte[] query, string transport)
    {
        DnsMessage decoded;
        try
        {
            decoded = DnsMessage.Decode(query);
        }
        catch (FormatException)
        {
            return null;
        }

        Received.Enqueue((transport, decoded));
        Queries.Enqueue((transport, decoded.QuestionName.ToString(), (DnsRecordType)decoded.QuestionType));
        if (handler(decoded) is not { } response)
        {
            return null;
        }

        var encoded = DnsMessage.Encode(response);
        var limit = decoded.HasEdns ? Math.Max(512, decoded.EdnsUdpSize) : 512;
        if (transport == "udp" && (TruncateUdp || encoded.Length > limit))
        {
            encoded = DnsMessage.Encode(new DnsMessage
            {
                Id = response.Id,
                IsResponse = true,
                Truncated = true,
                Authoritative = response.Authoritative,
                RecursionDesired = response.RecursionDesired,
                RecursionAvailable = response.RecursionAvailable,
                Rcode = response.Rcode,
                QuestionName = response.QuestionName,
                QuestionType = response.QuestionType,
                HasEdns = response.HasEdns,
                DnssecOk = response.DnssecOk,
            });
        }

        return encoded;
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _stop.Cancel();
        _udp.Dispose();
        _tcp.Stop();
        _stop.Dispose();
    }
}
