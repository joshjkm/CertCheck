using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace CertCheck.Core.Dns;

/// <summary>Helpers for DNS names, record types and DNS server addresses.</summary>
public static class DnsNames
{
    /// <summary>
    /// Returns the mnemonic of a record type, e.g. <c>MX</c>, or the generic <c>TYPEnnn</c> form (RFC 3597) for a type
    /// without one.
    /// </summary>
    /// <param name="type">The record type.</param>
    /// <returns>The type name.</returns>
    public static string TypeName(DnsRecordType type) =>
        Enum.IsDefined(type) ? type.ToString() : $"TYPE{((int)type).ToString(CultureInfo.InvariantCulture)}";

    /// <summary>Removes the trailing dot from a name read from a response and lower-cases it.</summary>
    /// <param name="name">The name; null is treated as empty.</param>
    /// <returns>The trimmed, lower-case name.</returns>
    public static string Trim(string? name) => (name ?? string.Empty).TrimEnd('.').ToLowerInvariant();

    /// <summary>Returns whether two DNS names are the same (case-insensitive, trailing dot ignored).</summary>
    /// <param name="a">The first name.</param>
    /// <param name="b">The second name.</param>
    /// <returns>True when the names are the same.</returns>
    public static bool Equal(string? a, string? b) => string.Equals(Trim(a), Trim(b), StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Returns whether <paramref name="name"/> equals <paramref name="domain"/> or is a subdomain of it.
    /// </summary>
    /// <param name="name">The name to test.</param>
    /// <param name="domain">The domain.</param>
    /// <returns>True when the name is at or below the domain.</returns>
    public static bool IsAtOrBelow(string name, string domain)
    {
        var n = Trim(name);
        var d = Trim(domain);
        return n == d || n.EndsWith("." + d, StringComparison.Ordinal);
    }

    /// <summary>
    /// Validates a name typed by the user and converts it to the form sent on the wire: trimmed, no trailing dot,
    /// lower-case ASCII (internationalized names become punycode). Underscores (<c>_dmarc</c>, <c>_domainkey</c>) and
    /// <c>*</c> labels are allowed.
    /// </summary>
    /// <param name="input">The name as typed.</param>
    /// <returns>The normalized name.</returns>
    /// <exception cref="DnsInputException">The name is empty or not a valid DNS name.</exception>
    public static string Normalize(string? input)
    {
        var text = (input ?? string.Empty).Trim();
        if (text.EndsWith('.') && text.Length > 1)
        {
            text = text[..^1];
        }

        if (text.Length == 0)
        {
            throw new DnsInputException("Enter a domain name.");
        }

        string ascii;
        try
        {
            ascii = text.All(char.IsAscii) ? text.ToLowerInvariant() : new IdnMapping { AllowUnassigned = true }.GetAscii(text).ToLowerInvariant();
        }
        catch (ArgumentException ex)
        {
            throw new DnsInputException($"'{text}' is not a valid domain name.", ex);
        }

        if (ascii.Length > 253)
        {
            throw new DnsInputException($"'{text}' is longer than the 253 characters a DNS name may have.");
        }

        foreach (var label in ascii.Split('.'))
        {
            if (label.Length == 0)
            {
                throw new DnsInputException($"'{text}' has an empty label (two dots in a row).");
            }

            if (label.Length > 63)
            {
                throw new DnsInputException($"'{text}' has a label longer than 63 characters.");
            }

            if (!label.All(c => c is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-' or '_' or '*'))
            {
                throw new DnsInputException($"'{text}' contains characters that aren't allowed in a DNS name.");
            }
        }

        return ascii;
    }

    /// <summary>
    /// Returns the reverse lookup name for an address, e.g. 192.0.2.1 → 1.2.0.192.in-addr.arpa; an IPv6 address becomes
    /// nibbles under ip6.arpa, and an IPv4-mapped IPv6 address is treated as IPv4.
    /// </summary>
    /// <param name="address">The address.</param>
    /// <returns>The name to query for PTR records, without a trailing dot.</returns>
    public static string ReverseName(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        var bytes = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return string.Join('.', bytes.Reverse().Select(b => b.ToString(CultureInfo.InvariantCulture))) + ".in-addr.arpa";
        }

        var builder = new StringBuilder();
        for (var i = bytes.Length - 1; i >= 0; i--)
        {
            builder.Append(CultureInfo.InvariantCulture, $"{bytes[i] & 0xF:x}.{bytes[i] >> 4:x}.");
        }

        return builder.Append("ip6.arpa").ToString();
    }

    /// <summary>Formats a server endpoint as text: <c>8.8.8.8:53</c> or <c>[2001:db8::1]:53</c>.</summary>
    /// <param name="endPoint">The endpoint.</param>
    /// <returns>The address and port.</returns>
    public static string Format(IPEndPoint endPoint) => endPoint.AddressFamily == AddressFamily.InterNetworkV6
        ? $"[{endPoint.Address}]:{endPoint.Port.ToString(CultureInfo.InvariantCulture)}"
        : $"{endPoint.Address}:{endPoint.Port.ToString(CultureInfo.InvariantCulture)}";

    /// <summary>Formats a server endpoint like <see cref="Format"/>, but leaves out the default port 53.</summary>
    /// <param name="endPoint">The endpoint.</param>
    /// <returns>The address alone for port 53, otherwise the address and port.</returns>
    public static string FormatShort(IPEndPoint endPoint) => endPoint.Port == 53
        ? endPoint.Address.ToString()
        : Format(endPoint);
}

/// <summary>
/// A DNS server as typed by the user: the system resolver, an address (with optional port) or a host name.
/// </summary>
public sealed record DnsServerAddress
{
    /// <summary>
    /// Initializes a new instance of the <see cref="DnsServerAddress"/> record; use <see cref="System"/> or
    /// <see cref="Parse"/>.
    /// </summary>
    private DnsServerAddress()
    {
    }

    /// <summary>
    /// Gets a value indicating whether this is the system resolver (the DNS servers configured on this computer).
    /// </summary>
    public bool IsSystem { get; private init; }

    /// <summary>Gets the address and port, when the server was given as an IP address.</summary>
    public IPEndPoint? EndPoint { get; private init; }

    /// <summary>Gets the host name, when the server was given by name (resolved before use).</summary>
    public string? HostName { get; private init; }

    /// <summary>Gets the port to query (default 53).</summary>
    public int Port { get; private init; } = 53;

    /// <summary>Gets the system resolver: the DNS servers configured on this computer.</summary>
    public static DnsServerAddress System { get; } = new() { IsSystem = true };

    /// <summary>
    /// Gets the canonical text for the recent-servers list, e.g. "8.8.8.8", "[2001:db8::1]:5353" or "dns.google"; empty
    /// for the system resolver.
    /// </summary>
    public string Text => IsSystem ? string.Empty
        : EndPoint is not null ? DnsNames.FormatShort(EndPoint)
        : Port == 53 ? HostName! : $"{HostName}:{Port.ToString(CultureInfo.InvariantCulture)}";

    /// <summary>
    /// Parses a DNS server as typed: "" or "system", "8.8.8.8", "8.8.8.8:5353", "2001:4860:4860::8888",
    /// "[2001:4860:4860::8888]:53", "dns.google" or "dns.google:53".
    /// </summary>
    /// <param name="text">The server as typed; null or empty means the system resolver.</param>
    /// <returns>The parsed server.</returns>
    /// <exception cref="DnsInputException">The text is not a valid server.</exception>
    public static DnsServerAddress Parse(string? text)
    {
        var value = (text ?? string.Empty).Trim();
        if (value.Length == 0 || value.Equals("system", StringComparison.OrdinalIgnoreCase))
        {
            return System;
        }

        if (value.Contains("://", StringComparison.Ordinal))
        {
            throw new DnsInputException($"'{value}' looks like a URL. Enter the DNS server's IP address or host name, e.g. 8.8.8.8.");
        }

        // Bare IPv6 (several colons, no brackets) or IPv4.
        if (!value.StartsWith('[') && TryParseAddress(value, out var bare))
        {
            return new DnsServerAddress { EndPoint = new IPEndPoint(bare, 53) };
        }

        var host = value;
        var port = 53;
        if (value.StartsWith('['))
        {
            var close = value.IndexOf(']');
            if (close < 0)
            {
                throw new DnsInputException($"'{value}' has an unterminated IPv6 address.");
            }

            host = value[1..close];
            var rest = value[(close + 1)..];
            if (rest.Length > 0)
            {
                port = rest.StartsWith(':') ? ParsePort(rest[1..], value) : throw new DnsInputException($"'{value}' is not a valid DNS server.");
            }

            return TryParseAddress(host, out var v6) && v6.AddressFamily == AddressFamily.InterNetworkV6
                ? new DnsServerAddress { EndPoint = new IPEndPoint(v6, port) }
                : throw new DnsInputException($"'{host}' is not a valid IPv6 address.");
        }

        var colon = value.LastIndexOf(':');
        if (colon > 0)
        {
            host = value[..colon];
            port = ParsePort(value[(colon + 1)..], value);
        }

        if (TryParseAddress(host, out var address))
        {
            return new DnsServerAddress { EndPoint = new IPEndPoint(address, port) };
        }

        if (host.All(c => char.IsAsciiDigit(c) || c == '.'))
        {
            throw new DnsInputException($"'{value}' is not a valid IP address.");
        }

        string name;
        try
        {
            name = DnsNames.Normalize(host);
        }
        catch (DnsInputException)
        {
            throw new DnsInputException($"'{value}' is not a valid DNS server. Enter an IP address (e.g. 8.8.8.8) or a host name.");
        }

        return name.Contains('_') || name.Contains('*')
            ? throw new DnsInputException($"'{value}' is not a valid DNS server host name.")
            : new DnsServerAddress { HostName = name, Port = port };
    }

    /// <summary>Parses an IP address, requiring the full dotted-quad decimal form for IPv4.</summary>
    /// <remarks>
    /// <see cref="IPAddress.TryParse(string?, out IPAddress?)"/> also accepts shorthand like "8.8" (read as 8.0.0.8),
    /// leading zeros as octal ("010.0.0.1" is 8.0.0.1) and hex ("0x0a.0.0.1"), where most other software, OpenSSL's
    /// certificate matching included, would mean a different address.
    /// </remarks>
    /// <param name="text">The text to parse.</param>
    /// <param name="address">
    /// The parsed address, or <see cref="IPAddress.None"/> when the text is not an address.
    /// </param>
    /// <returns>True when the text is an IPv6 address or an IPv4 address in dotted-quad decimal form.</returns>
    public static bool TryParseAddress(string text, out IPAddress address)
    {
        address = IPAddress.None;
        if (!IPAddress.TryParse(text, out var parsed))
        {
            return false;
        }

        // An IPv4 address prints as plain dotted-quad decimal, so any other spelling differs from its own text.
        if (parsed.AddressFamily == AddressFamily.InterNetwork && parsed.ToString() != text)
        {
            return false;
        }

        address = parsed;
        return true;
    }

    /// <summary>
    /// Parses a port number from 1 to 65535; <paramref name="value"/> is the whole server text, for the error message.
    /// </summary>
    private static int ParsePort(string text, string value) =>
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is > 0 and <= 65535
            ? port
            : throw new DnsInputException($"'{value}' has an invalid port number.");
}
