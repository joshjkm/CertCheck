using System.Buffers;
using System.Globalization;
using System.Net.Sockets;
using System.Text;

namespace CertCheck.Core.Tls;

/// <summary>
/// The plain-text SMTP exchange that precedes TLS on a mail server (RFC 3207): read the greeting, send <c>EHLO</c>,
/// check that <c>STARTTLS</c> is offered, send <c>STARTTLS</c> and wait for 220. Never sends mail.
/// </summary>
internal static class SmtpStartTls
{
    /// <summary>The EHLO identity: fixed and non-identifying (".invalid" can never be a real name).</summary>
    internal const string EhloName = "certcheck.invalid";

    /// <summary>Most bytes read for the whole exchange (all replies together).</summary>
    internal const int MaxExchangeBytes = 64 * 1024;

    /// <summary>Most reply lines read for the whole exchange.</summary>
    internal const int MaxExchangeLines = 200;

    /// <summary>Longest piece of server text quoted in an error message.</summary>
    private const int MaxQuotedLength = 300;

    /// <summary>
    /// Runs the exchange on a connected socket and leaves it ready for the TLS handshake (nothing after the final reply
    /// has been read). Each read waits at most the socket's receive timeout.
    /// </summary>
    /// <param name="socket">
    /// The connected socket; cancellation is expected to dispose it to unblock a pending read.
    /// </param>
    /// <param name="cancellationToken">Cancels the exchange.</param>
    /// <returns>The first line of the server's greeting.</returns>
    /// <exception cref="TlsScanException">
    /// The server did not get as far as accepting STARTTLS (see <see cref="TlsScanException.Kind"/>).
    /// </exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    internal static string Negotiate(Socket socket, CancellationToken cancellationToken)
    {
        var connection = new SmtpConnection(socket, cancellationToken);

        Reply greeting;
        try
        {
            greeting = connection.ReadReply();
        }
        catch (SmtpIoException ex)
        {
            throw ex.Problem switch
            {
                SmtpIoProblem.TooLong => new TlsScanException(
                    $"The server's SMTP greeting is too long (more than {MaxExchangeLines} lines or {MaxExchangeBytes / 1024} KiB).",
                    ex, TlsFailureKind.BadGreeting),
                SmtpIoProblem.TimedOut => new TlsScanException(
                    $"The server did not send an SMTP greeting within {Seconds(socket.ReceiveTimeout)}.", ex, TlsFailureKind.NoGreeting),
                SmtpIoProblem.Closed => new TlsScanException(
                    "The server closed the connection without sending an SMTP greeting.", ex, TlsFailureKind.NoGreeting),
                _ => new TlsScanException(
                    $"The connection failed while waiting for the SMTP greeting: {ex.Message}", ex, TlsFailureKind.NoGreeting),
            };
        }

        var banner = greeting.Lines[0];
        if (greeting.Code != 220)
        {
            throw new TlsScanException($"The server did not send a 220 (ready) SMTP greeting; it said: {Quote(greeting)}",
                kind: TlsFailureKind.BadGreeting, banner: banner);
        }

        // A failure here happens before STARTTLS is sent, so it is an EHLO rejection, not a STARTTLS refusal.
        var ehlo = Exchange(connection, $"EHLO {EhloName}", "EHLO", TlsFailureKind.EhloRejected, banner);
        if (ehlo.Code != 250)
        {
            throw new TlsScanException($"The server rejected EHLO {EhloName}: {Quote(ehlo)}", kind: TlsFailureKind.EhloRejected, banner: banner);
        }

        if (!ehlo.Lines.Any(IsStartTlsCapability))
        {
            connection.TrySend("QUIT");
            var extensions = ehlo.Lines.Skip(1).Select(TextAfterCode).Where(e => e.Length > 0).ToList();
            var listed = extensions.Count == 0 ? "none" : Truncate(string.Join(", ", extensions));
            throw new TlsScanException($"The server does not offer STARTTLS (extensions it lists: {listed}).",
                kind: TlsFailureKind.StartTlsNotOffered, banner: banner);
        }

        var startTls = Exchange(connection, "STARTTLS", "STARTTLS", TlsFailureKind.StartTlsRefused, banner);
        if (startTls.Code != 220)
        {
            throw new TlsScanException($"The server refused STARTTLS: {Quote(startTls)}", kind: TlsFailureKind.StartTlsRefused, banner: banner);
        }

        return banner;
    }

    /// <summary>Returns whether an EHLO reply line advertises exactly the STARTTLS extension (in any case).</summary>
    /// <param name="line">One line of the EHLO reply, e.g. <c>250-STARTTLS</c>.</param>
    /// <returns>True when the text after the reply code and separator is STARTTLS.</returns>
    internal static bool IsStartTlsCapability(string line) =>
        line.Length >= 4 && line[3] is '-' or ' ' && line[4..].Trim().Equals("STARTTLS", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Sends a command and reads its reply; any failure is reported as <paramref name="failureKind"/>.
    /// </summary>
    private static Reply Exchange(SmtpConnection connection, string command, string step, TlsFailureKind failureKind, string banner)
    {
        try
        {
            connection.Send(command);
            return connection.ReadReply();
        }
        catch (SmtpIoException ex)
        {
            var problem = ex.Problem switch
            {
                SmtpIoProblem.TooLong => $"the reply is too long (more than {MaxExchangeLines} lines or {MaxExchangeBytes / 1024} KiB in all)",
                SmtpIoProblem.TimedOut => "timed out waiting for the reply",
                SmtpIoProblem.Closed => "the server closed the connection",
                _ => ex.Message,
            };
            throw new TlsScanException($"The SMTP exchange failed at {step}: {problem}.", ex, failureKind, banner);
        }
    }

    /// <summary>Returns the text of a reply line after its code and separator, trimmed.</summary>
    private static string TextAfterCode(string line) => line.Length > 4 ? line[4..].Trim() : string.Empty;

    /// <summary>Returns a reply's lines joined for an error message, shortened by <see cref="Truncate"/>.</summary>
    private static string Quote(Reply reply) => Truncate(string.Join(" ", reply.Lines));

    /// <summary>Shortens text to <see cref="MaxQuotedLength"/> characters, adding an ellipsis when cut.</summary>
    private static string Truncate(string text) => text.Length <= MaxQuotedLength ? text : text[..MaxQuotedLength] + "…";

    /// <summary>Formats a time in milliseconds as seconds, e.g. "10 s".</summary>
    private static string Seconds(int milliseconds) =>
        (milliseconds / 1000.0).ToString("0.###", CultureInfo.InvariantCulture) + " s";

    /// <summary>
    /// One SMTP reply: its lines (without line endings) and the code from the first line (-1 if none).
    /// </summary>
    private sealed record Reply(IReadOnlyList<string> Lines)
    {
        /// <summary>
        /// Gets the reply code from the first line, or -1 when the line doesn't start with three digits.
        /// </summary>
        public int Code { get; } = Lines[0].Length >= 3 && Lines[0][..3].All(char.IsAsciiDigit)
            ? int.Parse(Lines[0].AsSpan(0, 3), CultureInfo.InvariantCulture)
            : -1;
    }

    /// <summary>How reading or writing during the SMTP exchange failed.</summary>
    private enum SmtpIoProblem
    {
        /// <summary>No data arrived within the socket's receive timeout.</summary>
        TimedOut,
        /// <summary>The server closed the connection.</summary>
        Closed,
        /// <summary>Another socket error.</summary>
        Failed,
        /// <summary>The replies exceeded <see cref="MaxExchangeBytes"/> or <see cref="MaxExchangeLines"/>.</summary>
        TooLong,
    }

    /// <summary>A failure during the SMTP exchange, classified so the caller can describe it.</summary>
    private sealed class SmtpIoException(SmtpIoProblem problem, string message, Exception? inner = null) : Exception(message, inner)
    {
        /// <summary>Gets how the exchange failed.</summary>
        public SmtpIoProblem Problem { get; } = problem;
    }

    /// <summary>
    /// Line-oriented reads and writes on the socket. Bytes are peeked first and only consumed up to the end of the
    /// current line, so nothing beyond the final reply (such as the start of the TLS handshake) is ever taken.
    /// </summary>
    private sealed class SmtpConnection(Socket socket, CancellationToken cancellationToken)
    {
        private readonly byte[] _buffer = new byte[512];
        /// <summary>
        /// Bytes consumed so far in the whole exchange, checked against <see cref="MaxExchangeBytes"/>.
        /// </summary>
        private int _bytesRead;
        /// <summary>Lines read so far in the whole exchange, checked against <see cref="MaxExchangeLines"/>.</summary>
        private int _linesRead;

        /// <summary>
        /// Reads lines while they are continuation lines (three digits then '-', RFC 5321 §4.2.1). Any other line ends
        /// the reply, so a non-SMTP banner (e.g. "SSH-2.0-…" or "* OK …") is returned at once instead of waiting for
        /// more.
        /// </summary>
        public Reply ReadReply()
        {
            var lines = new List<string>();
            while (true)
            {
                var line = ReadLine();
                lines.Add(line);
                if (!IsContinuation(line))
                {
                    return new Reply(lines);
                }
            }
        }

        /// <summary>Returns whether a line is a continuation line: three digits followed by '-'.</summary>
        private static bool IsContinuation(string line) =>
            line.Length >= 4 && char.IsAsciiDigit(line[0]) && char.IsAsciiDigit(line[1]) && char.IsAsciiDigit(line[2]) && line[3] == '-';

        /// <summary>Sends one command line, terminated with CRLF.</summary>
        public void Send(string command)
        {
            var bytes = Encoding.ASCII.GetBytes(command + "\r\n");
            Io(() => socket.Send(bytes));
        }

        /// <summary>
        /// Sends a command, ignoring failures (the caller is about to give up on the connection anyway).
        /// </summary>
        public void TrySend(string command)
        {
            try
            {
                Send(command);
            }
            catch (SmtpIoException)
            {
            }
        }

        /// <summary>
        /// Reads one line (CRLF or bare LF) and returns it without the line ending; control characters become spaces.
        /// </summary>
        private string ReadLine()
        {
            if (_linesRead >= MaxExchangeLines)
            {
                throw new SmtpIoException(SmtpIoProblem.TooLong, "Too many reply lines.");
            }

            var line = new ArrayBufferWriter<byte>(128);
            while (true)
            {
                var available = Io(() => socket.Receive(_buffer, 0, _buffer.Length, SocketFlags.Peek));
                if (available == 0)
                {
                    throw new SmtpIoException(SmtpIoProblem.Closed, "The server closed the connection.");
                }

                var newline = Array.IndexOf(_buffer, (byte)'\n', 0, available);
                var take = newline >= 0 ? newline + 1 : available;
                if (_bytesRead + take > MaxExchangeBytes)
                {
                    throw new SmtpIoException(SmtpIoProblem.TooLong, "Reply too long.");
                }

                // Consume exactly the peeked bytes up to (and including) the line feed.
                for (var consumed = 0; consumed < take;)
                {
                    var received = Io(() => socket.Receive(_buffer, consumed, take - consumed, SocketFlags.None));
                    if (received == 0)
                    {
                        throw new SmtpIoException(SmtpIoProblem.Closed, "The server closed the connection.");
                    }

                    consumed += received;
                }

                _bytesRead += take;
                line.Write(_buffer.AsSpan(0, newline >= 0 ? newline : take));
                if (newline >= 0)
                {
                    _linesRead++;
                    return Decode(line.WrittenSpan);
                }
            }
        }

        /// <summary>
        /// Decodes a line as UTF-8 without its trailing CR, replacing control characters with spaces.
        /// </summary>
        private static string Decode(ReadOnlySpan<byte> bytes)
        {
            if (!bytes.IsEmpty && bytes[^1] == (byte)'\r')
            {
                bytes = bytes[..^1];
            }

            var text = Encoding.UTF8.GetString(bytes);
            return string.Create(text.Length, text, static (span, source) =>
            {
                for (var i = 0; i < source.Length; i++)
                {
                    span[i] = char.IsControl(source[i]) ? ' ' : source[i];
                }
            });
        }

        /// <summary>
        /// Runs a blocking socket call, turning cancellation (which disposes the socket) into
        /// <see cref="OperationCanceledException"/> and socket errors into <see cref="SmtpIoException"/>.
        /// </summary>
        private int Io(Func<int> operation)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                return operation();
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException && cancellationToken.IsCancellationRequested)
            {
                throw new OperationCanceledException(cancellationToken);
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.TimedOut)
            {
                throw new SmtpIoException(SmtpIoProblem.TimedOut, "Timed out waiting for the server.", ex);
            }
            catch (SocketException ex)
            {
                throw new SmtpIoException(SmtpIoProblem.Failed, ex.Message, ex);
            }
        }
    }
}
