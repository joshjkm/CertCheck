using System.Net;

namespace CertCheck.Core.Dns;

/// <summary>DNS record types CertCheck can query (values are the IANA type codes).</summary>
public enum DnsRecordType
{
    /// <summary>IPv4 address.</summary>
    A = 1,
    /// <summary>Authoritative name server of a zone.</summary>
    NS = 2,
    /// <summary>Canonical name: the name is an alias for another name.</summary>
    CNAME = 5,
    /// <summary>Start of authority: the zone's primary server, contact and timers.</summary>
    SOA = 6,
    /// <summary>Domain name pointer, used for reverse lookups.</summary>
    PTR = 12,
    /// <summary>Mail exchange: a mail server for the domain, with its preference.</summary>
    MX = 15,
    /// <summary>Text strings (SPF, DKIM, DMARC, domain verification).</summary>
    TXT = 16,
    /// <summary>IPv6 address.</summary>
    AAAA = 28,
    /// <summary>Service location (RFC 2782).</summary>
    SRV = 33,
    /// <summary>Naming authority pointer (RFC 3403).</summary>
    NAPTR = 35,
    /// <summary>Delegation signer: the digest of a child zone's DNSSEC key, published in the parent zone.</summary>
    DS = 43,
    /// <summary>DNSSEC signature over a record set.</summary>
    RRSIG = 46,
    /// <summary>DNSSEC proof that a name or record type does not exist (next secure record).</summary>
    NSEC = 47,
    /// <summary>DNSSEC public key of a zone.</summary>
    DNSKEY = 48,
    /// <summary>DANE certificate association for a TLS service (RFC 6698).</summary>
    TLSA = 52,
    /// <summary>Query for all record types; servers may answer with only some of them (RFC 8482).</summary>
    ANY = 255,
    /// <summary>Certification Authority Authorization: which CAs may issue certificates (RFC 8659).</summary>
    CAA = 257,
}

/// <summary>How a DNS query ended.</summary>
public enum DnsResponseStatus
{
    /// <summary>NOERROR: the name exists (there may still be no records of the requested type).</summary>
    NoError,

    /// <summary>NXDOMAIN: the name does not exist.</summary>
    NameError,

    /// <summary>
    /// SERVFAIL: the server could not get an answer (broken delegation, DNSSEC failure, unreachable servers).
    /// </summary>
    ServerFailure,

    /// <summary>
    /// REFUSED: the server won't answer this query (not authoritative and no recursion for this client).
    /// </summary>
    Refused,

    /// <summary>FORMERR: the server could not parse the query.</summary>
    FormatError,

    /// <summary>NOTIMP: the server doesn't support this kind of query.</summary>
    NotImplemented,

    /// <summary>Any other response code.</summary>
    OtherError,

    /// <summary>No response within the time limit.</summary>
    Timeout,

    /// <summary>The query could not be sent or the response could not be read.</summary>
    NetworkError,
}

/// <summary>One resource record, in a form that's easy to display and to inspect.</summary>
/// <param name="Name">The owner name, without the trailing dot.</param>
/// <param name="Type">The record type (may be a value outside <see cref="DnsRecordType"/> for unusual types).</param>
/// <param name="Ttl">The time to live in seconds.</param>
/// <param name="Data">The record data in zone-file presentation format, e.g. <c>10 mail.example.com.</c>.</param>
public sealed record DnsRecord(string Name, DnsRecordType Type, int Ttl, string Data)
{
    /// <summary>
    /// Gets the host name the record points to (CNAME, MX exchange, NS, PTR, SRV target), without the trailing dot.
    /// </summary>
    public string? Target { get; init; }

    /// <summary>Gets the MX preference or SRV priority.</summary>
    public int? Preference { get; init; }

    /// <summary>Gets the A or AAAA address.</summary>
    public IPAddress? Address { get; init; }

    /// <summary>
    /// Gets the TXT record's character strings joined without separators (how SPF, DKIM and DMARC read them).
    /// </summary>
    public string? Text { get; init; }

    /// <summary>Gets the TXT record's individual character strings (each is at most 255 bytes).</summary>
    public IReadOnlyList<string>? TextStrings { get; init; }

    /// <summary>Gets the CAA record's property (flags, tag and value).</summary>
    public CaaProperty? Caa { get; init; }

    /// <summary>Gets the type's mnemonic, e.g. <c>MX</c>, or <c>TYPEnnn</c> for a type without one.</summary>
    public string TypeName => DnsNames.TypeName(Type);
}

/// <summary>One CAA record (RFC 8659): which CA may issue, or another property, for a domain.</summary>
/// <param name="Flags">The flags byte; 128 is the issuer-critical flag.</param>
/// <param name="Tag">The property tag as published, e.g. <c>issue</c>, <c>issuewild</c>, <c>iodef</c>.</param>
/// <param name="Value">
/// The property value as published, e.g. <c>letsencrypt.org</c> or <c>ca.example; accounturi=…</c>.
/// </param>
public sealed record CaaProperty(int Flags, string Tag, string Value)
{
    /// <summary>
    /// Gets a value indicating whether the issuer-critical flag is set: a CA that doesn't understand the tag must not
    /// issue.
    /// </summary>
    public bool IsCritical => (Flags & 128) != 0;
}

/// <summary>The outcome of one query to one server.</summary>
public sealed record DnsResponse
{
    /// <summary>Gets the name that was queried.</summary>
    public required string QueryName { get; init; }
    /// <summary>Gets the record type that was queried.</summary>
    public required DnsRecordType QueryType { get; init; }

    /// <summary>Gets the server that answered (or the servers that were tried), e.g. <c>8.8.8.8:53</c>.</summary>
    public required string Server { get; init; }

    /// <summary>Gets how the query ended.</summary>
    public required DnsResponseStatus Status { get; init; }

    /// <summary>
    /// Gets the response code or failure as text, e.g. <c>NOERROR</c>, <c>NXDOMAIN</c> or <c>timed out</c>.
    /// </summary>
    public required string StatusText { get; init; }

    /// <summary>
    /// Gets a value indicating whether the AA flag is set: the answer comes from a server that is authoritative for the
    /// zone.
    /// </summary>
    public bool Authoritative { get; init; }

    /// <summary>Gets a value indicating whether the RA flag is set: the server offers recursive resolution.</summary>
    public bool RecursionAvailable { get; init; }

    /// <summary>
    /// Gets a value indicating whether the RD flag was set (recursion requested), as echoed by the server.
    /// </summary>
    public bool RecursionDesired { get; init; }

    /// <summary>
    /// Gets a value indicating whether the TC flag is set: the UDP response was truncated (CertCheck then retries over
    /// TCP).
    /// </summary>
    public bool Truncated { get; init; }

    /// <summary>
    /// Gets a value indicating whether the AD flag is set: the resolver validated the answer with DNSSEC.
    /// </summary>
    public bool AuthenticData { get; init; }

    /// <summary>Gets the records in the answer section.</summary>
    public IReadOnlyList<DnsRecord> Answers { get; init; } = [];
    /// <summary>Gets the records in the authority section.</summary>
    public IReadOnlyList<DnsRecord> Authority { get; init; } = [];
    /// <summary>Gets the records in the additional section.</summary>
    public IReadOnlyList<DnsRecord> Additional { get; init; } = [];

    /// <summary>Gets how long the query took.</summary>
    public TimeSpan Elapsed { get; init; }

    /// <summary>Gets the size of the response message in bytes (0 when there was no response).</summary>
    public int MessageSize { get; init; }

    /// <summary>
    /// Gets the explanation for a <see cref="DnsResponseStatus.Timeout"/> or
    /// <see cref="DnsResponseStatus.NetworkError"/> status.
    /// </summary>
    public string? Error { get; init; }

    /// <summary>
    /// Gets a value indicating whether the server answered (with any response code); false for timeouts and network
    /// errors.
    /// </summary>
    public bool Responded => Status is not (DnsResponseStatus.Timeout or DnsResponseStatus.NetworkError);

    /// <summary>Returns the answers of the given type, which excludes the CNAME records of an alias chain.</summary>
    /// <param name="type">The record type.</param>
    /// <returns>The matching answer records, in the order received.</returns>
    public IEnumerable<DnsRecord> AnswersOf(DnsRecordType type) => Answers.Where(r => r.Type == type);

    /// <summary>
    /// Gets the CNAME chain that led to the answer, in order (empty when the name is not an alias, or when CNAME
    /// records were queried).
    /// </summary>
    public IReadOnlyList<DnsRecord> AliasChain => QueryType == DnsRecordType.CNAME ? [] : Answers.Where(r => r.Type == DnsRecordType.CNAME).ToList();

    /// <summary>
    /// Gets the missing name that the queried alias leads to, or null when the answer isn't NXDOMAIN or the name isn't an
    /// alias. NXDOMAIN is about the end of the CNAME chain (RFC 6604): the queried name itself exists.
    /// </summary>
    public string? MissingAliasTarget => Status == DnsResponseStatus.NameError && AliasChain.Count > 0 ? AliasChain[^1].Target : null;

    /// <summary>Describes the outcome briefly, e.g. "NXDOMAIN (name does not exist)" or "timed out".</summary>
    /// <returns>The description.</returns>
    public string Describe() => Status switch
    {
        DnsResponseStatus.NoError => Answers.Count == 0 ? "NOERROR, no records" : "NOERROR",
        DnsResponseStatus.NameError => "NXDOMAIN (name does not exist)",
        DnsResponseStatus.ServerFailure => "SERVFAIL (server failure)",
        DnsResponseStatus.Refused => "REFUSED",
        DnsResponseStatus.Timeout or DnsResponseStatus.NetworkError => Error ?? StatusText,
        _ => StatusText,
    };
}

/// <summary>Settings for a resolver.</summary>
public sealed record DnsResolverOptions
{
    /// <summary>
    /// Gets the DNS server to ask: an IP address, <c>ip:port</c>, <c>[ipv6]:port</c> or a host name. Empty means the
    /// DNS servers configured on this computer ("system resolver"), queried directly by CertCheck.
    /// </summary>
    public string? Server { get; init; }

    /// <summary>Gets how long to wait for each response (default 5 seconds).</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Gets the number of retries per server after a timeout.</summary>
    public int Retries { get; init; } = 1;

    /// <summary>Gets a value indicating whether queries are sent over TCP instead of UDP.</summary>
    public bool UseTcpOnly { get; init; }

    /// <summary>
    /// Gets a value indicating whether the RD flag is set; turn it off to see what an authoritative server itself
    /// answers.
    /// </summary>
    public bool Recursion { get; init; } = true;

    /// <summary>
    /// Gets a value indicating whether the EDNS DO flag is set, so DNSSEC records (RRSIG…) are returned and the AD flag
    /// is reported.
    /// </summary>
    public bool RequestDnsSec { get; init; }
}

/// <summary>Thrown for input that can't be queried (an invalid name or DNS server).</summary>
/// <param name="message">The message to show the user.</param>
/// <param name="inner">The underlying error, if any.</param>
public sealed class DnsInputException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>Creates a resolver for the given options (resolving a DNS server given by name first).</summary>
/// <param name="options">The query settings, including the server to query.</param>
/// <param name="cancellationToken">Cancels resolving a server given by name.</param>
/// <returns>The resolver.</returns>
public delegate Task<IDnsResolver> DnsResolverFactory(DnsResolverOptions options, CancellationToken cancellationToken);

/// <summary>
/// Sends DNS queries. Implemented with CertCheck's own DNS client; the operating system's resolver is not used.
/// </summary>
public interface IDnsResolver
{
    /// <summary>
    /// Gets a description of the server(s) queried, e.g. "8.8.8.8" or "System resolver (10.0.0.1, 10.0.0.2)".
    /// </summary>
    string ServerDescription { get; }

    /// <summary>
    /// Queries one name. Never throws for DNS or network failures; they are reported in the response.
    /// </summary>
    /// <param name="name">The name to query.</param>
    /// <param name="type">The record type to query.</param>
    /// <param name="cancellationToken">Cancels the query.</param>
    /// <returns>The response, including timeouts, network errors and error response codes.</returns>
    Task<DnsResponse> QueryAsync(string name, DnsRecordType type, CancellationToken cancellationToken = default);
}
