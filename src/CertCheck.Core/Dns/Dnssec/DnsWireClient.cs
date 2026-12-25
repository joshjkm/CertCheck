using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace CertCheck.Core.Dns.Dnssec;

/// <summary>A query for the DNSSEC checks.</summary>
/// <param name="Name">The name to ask about.</param>
/// <param name="Type">The record type to ask for.</param>
/// <param name="Recursion">
/// Whether to set RD: ask the server to resolve the name (a resolver) or not (an authoritative server).
/// </param>
/// <param name="CheckingDisabled">
/// Whether to set CD: ask a validating resolver to return the data even when it fails validation.
/// </param>
/// <param name="Dnssec">Whether to set DO: ask for RRSIG, NSEC and NSEC3 records.</param>
public sealed record WireQuery(DnsName Name, int Type, bool Recursion = true, bool CheckingDisabled = true, bool Dnssec = true);

/// <summary>The outcome of one query to one server.</summary>
/// <param name="Query">The query sent.</param>
/// <param name="Server">The server asked.</param>
/// <param name="Message">The response, or null when no valid answer arrived.</param>
/// <param name="OverTcp">
/// Whether the query ended up going over TCP (after a truncated UDP answer, or because only TCP was asked for).
/// </param>
/// <param name="Elapsed">The time from the first try to the outcome.</param>
/// <param name="Error">
/// Why no response arrived, or null when one did. Also set for the SERVFAIL that <see cref="AuthoritativeSource"/> gives
/// when it can't follow a CNAME.
/// </param>
public sealed record WireResponse(WireQuery Query, IPEndPoint Server, DnsMessage? Message, bool OverTcp, TimeSpan Elapsed, string? Error)
{
    /// <summary>Gets a value indicating whether a valid response arrived.</summary>
    public bool Responded => Message is not null;

    /// <summary>
    /// Gets a value indicating whether no answer arrived over UDP within the timeout on any try: the query or its
    /// answer was lost, or the server is down. Not set for a refusal, a network error, or a truncated answer that then
    /// failed over TCP.
    /// </summary>
    public bool TimedOut { get; init; }

    /// <summary>Gets the response code, or -1 without a response.</summary>
    public int Rcode => Message?.Rcode ?? -1;

    /// <summary>Gets the answer section, or an empty list without a response.</summary>
    public IReadOnlyList<WireRecord> Answer => Message?.Answer ?? [];
    /// <summary>Gets the authority section, or an empty list without a response.</summary>
    public IReadOnlyList<WireRecord> Authority => Message?.Authority ?? [];
    /// <summary>Gets the additional section without the OPT record, or an empty list without a response.</summary>
    public IReadOnlyList<WireRecord> Additional => Message?.Additional ?? [];

    /// <summary>
    /// Gets the response code as text ("NOERROR", "NXDOMAIN", "SERVFAIL" and so on), or the error without a response.
    /// </summary>
    public string StatusText => Message is null ? Error ?? "no response" : RcodeText(Message.Rcode);

    /// <summary>
    /// Returns the mnemonic of a response code, e.g. "NXDOMAIN", or "RCODE n" for one without a mnemonic.
    /// </summary>
    /// <param name="rcode">The response code.</param>
    /// <returns>The display text.</returns>
    public static string RcodeText(int rcode) => rcode switch
    {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        16 => "BADVERS",
        _ => $"RCODE {rcode.ToString(CultureInfo.InvariantCulture)}",
    };
}

/// <summary>
/// Sends DNS queries over UDP (retried over TCP when the answer is truncated) and returns the messages with every
/// record's data as sent, which the DNSSEC checks need. Unlike the DnsClient library it can set the CD flag. Never
/// throws for DNS or network failures; they are reported in the response.
/// </summary>
/// <param name="timeout">The time to wait for each answer.</param>
/// <param name="udpAttempts">The number of UDP tries per query (a lost datagram is retried).</param>
public sealed class DnsWireClient(TimeSpan timeout, int udpAttempts = 2)
{
    /// <summary>The largest message accepted, in bytes.</summary>
    private const int MaxMessage = 65535;

    /// <summary>Gets the time to wait for each answer.</summary>
    public TimeSpan Timeout { get; } = timeout;

    /// <summary>
    /// Sends one query to one server over UDP, trying again when no answer arrives, and over TCP when the answer is
    /// truncated.
    /// </summary>
    /// <param name="server">The server to ask.</param>
    /// <param name="query">The query to send.</param>
    /// <param name="cancellationToken">Cancels the query.</param>
    /// <param name="tcpOnly">Whether to skip UDP and ask over TCP only.</param>
    /// <returns>The response, or why none arrived.</returns>
    /// <exception cref="OperationCanceledException">The caller cancelled.</exception>
    public async Task<WireResponse> QueryAsync(IPEndPoint server, WireQuery query, CancellationToken cancellationToken = default, bool tcpOnly = false)
    {
        var stopwatch = Stopwatch.StartNew();
        if (!tcpOnly)
        {
            string? error = null;
            var truncated = false;
            var timedOut = false;
            for (var attempt = 0; attempt < Math.Max(1, udpAttempts) && !truncated; attempt++)
            {
                var (message, failure, timeout) = await UdpAsync(server, query, cancellationToken).ConfigureAwait(false);
                if (message is { Truncated: false })
                {
                    return new WireResponse(query, server, message, false, stopwatch.Elapsed, null);
                }

                truncated = message is not null;
                error = failure;
                timedOut = timeout;
                if (failure is not null && !timeout)
                {
                    // Refused or unreachable: another try won't help.
                    break;
                }
            }

            if (!truncated)
            {
                // As with a resolver, TCP is only used for answers that don't fit in UDP; TCP support is checked on its
                // own elsewhere.
                return new WireResponse(query, server, null, false, stopwatch.Elapsed, error) { TimedOut = timedOut };
            }
        }

        var (tcpMessage, tcpFailure) = await TcpAsync(server, query, cancellationToken).ConfigureAwait(false);
        return new WireResponse(query, server, tcpMessage, true, stopwatch.Elapsed, tcpMessage is null ? tcpFailure : null);
    }

    /// <summary>
    /// Sends the query over UDP once and waits until the timeout for the datagram that answers it, ignoring any other.
    /// </summary>
    private async Task<(DnsMessage? Message, string? Error, bool TimedOut)> UdpAsync(IPEndPoint server, WireQuery query, CancellationToken cancellationToken)
    {
        var id = RandomNumberGenerator.GetInt32(0, 65536);
        var request = DnsMessage.EncodeQuery(id, query.Name, query.Type, query.Recursion, query.CheckingDisabled, query.Dnssec);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Timeout);
        try
        {
            using var udp = new UdpClient(server.AddressFamily);
            udp.Connect(server);
            await udp.SendAsync(request, timeout.Token).ConfigureAwait(false);
            while (true)
            {
                var received = await udp.ReceiveAsync(timeout.Token).ConfigureAwait(false);
                if ((Match(received.Buffer, id, query) ?? CutOff(received.Buffer, id)) is { } message)
                {
                    return (message, null, false);
                }

                // Not the answer to this query (or garbage): keep waiting until the timeout.
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return (null, $"No response from {Format(server)} within {Seconds()} s", true);
        }
        catch (SocketException ex)
        {
            return (null, ex.SocketErrorCode == SocketError.ConnectionReset
                ? $"{Format(server)} refused the query (port 53 closed)"
                : $"Query to {Format(server)} failed: {ex.Message}", false);
        }
    }

    /// <summary>
    /// Sends the query over TCP, prefixed with its two-byte length (RFC 1035 §4.2.2), and reads one answer.
    /// </summary>
    private async Task<(DnsMessage? Message, string? Error)> TcpAsync(IPEndPoint server, WireQuery query, CancellationToken cancellationToken)
    {
        var id = RandomNumberGenerator.GetInt32(0, 65536);
        var request = DnsMessage.EncodeQuery(id, query.Name, query.Type, query.Recursion, query.CheckingDisabled, query.Dnssec, udpSize: 65535);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Timeout);
        try
        {
            using var socket = new Socket(server.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            await socket.ConnectAsync(server, timeout.Token).ConfigureAwait(false);
            var framed = new byte[request.Length + 2];
            BinaryPrimitives.WriteUInt16BigEndian(framed, (ushort)request.Length);
            request.CopyTo(framed, 2);
            await socket.SendAsync(framed, SocketFlags.None, timeout.Token).ConfigureAwait(false);
            await using var stream = new NetworkStream(socket, ownsSocket: false);
            var lengthBytes = new byte[2];
            await stream.ReadExactlyAsync(lengthBytes, timeout.Token).ConfigureAwait(false);
            var response = new byte[BinaryPrimitives.ReadUInt16BigEndian(lengthBytes)];
            await stream.ReadExactlyAsync(response, timeout.Token).ConfigureAwait(false);
            return Match(response, id, query) is { } message
                ? (message, null)
                : (null, $"{Format(server)} sent an invalid answer over TCP");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return (null, $"No response from {Format(server)} over TCP within {Seconds()} s");
        }
        catch (Exception ex) when (ex is SocketException or IOException or EndOfStreamException)
        {
            return (null, $"TCP query to {Format(server)} failed: {ex.Message}");
        }
    }

    /// <summary>
    /// Decodes <paramref name="data"/> and returns the message when it answers this query (same ID and question),
    /// otherwise null.
    /// </summary>
    private static DnsMessage? Match(byte[] data, int id, WireQuery query)
    {
        if (data.Length > MaxMessage)
        {
            return null;
        }

        try
        {
            var message = DnsMessage.Decode(data);
            var sameQuestion = message.QuestionName == query.Name && message.QuestionType == query.Type;

            // Some servers leave the question out of error answers (FORMERR, NOTIMP).
            var errorWithoutQuestion = message.Rcode != 0 && message.QuestionType == 0 && message.QuestionName.IsRoot;
            return message.IsResponse && message.Id == id && (sameQuestion || errorWithoutQuestion) ? message : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>
    /// Returns an empty truncated message when <paramref name="data"/>, which can't be decoded, is an answer to the query
    /// with this ID that has the truncated (TC) flag set: some servers cut the message off in the middle of a record.
    /// Otherwise null. The question may be cut off too, so only the ID is checked; the answer is then fetched over TCP.
    /// </summary>
    private static DnsMessage? CutOff(byte[] data, int id)
    {
        const int ResponseAndTruncated = 0x8200;
        if (data.Length < 12 || BinaryPrimitives.ReadUInt16BigEndian(data) != id ||
            (BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(2)) & ResponseAndTruncated) != ResponseAndTruncated)
        {
            return null;
        }

        try
        {
            // It can be decoded, so it was ignored for another reason, such as another question.
            _ = DnsMessage.Decode(data);
            return null;
        }
        catch (FormatException)
        {
            return new DnsMessage { Id = id, IsResponse = true, Truncated = true };
        }
    }

    /// <summary>Formats the timeout in seconds, for messages.</summary>
    private string Seconds() => Timeout.TotalSeconds.ToString("0.#", CultureInfo.InvariantCulture);

    /// <summary>Formats a server for messages: the address alone when the port is 53.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The display text.</returns>
    internal static string Format(IPEndPoint server) => DnsNames.FormatShort(server);
}
