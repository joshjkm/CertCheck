using System.Globalization;
using System.Net;
using System.Text;
using CertCheck.Core.Analysis;

namespace CertCheck.Core.Dns;

/// <summary>Input for the DNS Lookup tool: the name to look up and the record types to query.</summary>
public sealed record DnsLookupRequest
{
    /// <summary>Gets the domain name, or an IP address (looked up as PTR on its reverse name).</summary>
    public required string Name { get; init; }

    /// <summary>Gets the record types to query; ignored for an IP address, which is always looked up as PTR.</summary>
    public required IReadOnlyList<DnsRecordType> Types { get; init; }
}

/// <summary>
/// The result of a DNS lookup: the responses from the queried server (and from a second server, when compared) with the
/// findings that explain them.
/// </summary>
public sealed record DnsLookupResult
{
    /// <summary>Gets the name that was queried (the reverse name when an IP address was entered).</summary>
    public required string QueryName { get; init; }

    /// <summary>Gets the IP address that was entered, when the lookup is a reverse (PTR) lookup.</summary>
    public IPAddress? ReverseOf { get; init; }

    /// <summary>Gets the description of the server queried.</summary>
    public required string Server { get; init; }
    /// <summary>Gets one response per record type, in the order the types were requested.</summary>
    public required IReadOnlyList<DnsResponse> Responses { get; init; }

    /// <summary>Gets the description of the comparison server, or null when none was used.</summary>
    public string? ComparisonServer { get; init; }
    /// <summary>
    /// Gets the comparison server's responses, in the same order as <see cref="Responses"/> (empty without a comparison
    /// server).
    /// </summary>
    public IReadOnlyList<DnsResponse> ComparisonResponses { get; init; } = [];

    /// <summary>Gets the findings about the answers and, with a comparison server, about the differences.</summary>
    public required IReadOnlyList<Finding> Findings { get; init; }

    /// <summary>
    /// Gets a value indicating whether at least one query got a response (not every query timed out or failed to send).
    /// </summary>
    public bool AnyResponse => Responses.Any(r => r.Responded);
}

/// <summary>The DNS Lookup tool: queries one name for one or more record types and explains the answers.</summary>
public static class DnsLookup
{
    /// <summary>
    /// Gets the record types of the "common records" choice: A, AAAA, CNAME, MX, TXT, NS, SOA and CAA.
    /// </summary>
    public static IReadOnlyList<DnsRecordType> CommonTypes { get; } =
    [
        DnsRecordType.A, DnsRecordType.AAAA, DnsRecordType.CNAME, DnsRecordType.MX, DnsRecordType.TXT,
        DnsRecordType.NS, DnsRecordType.SOA, DnsRecordType.CAA,
    ];

    /// <summary>
    /// Queries the requested name for each record type at the same time, optionally on a second server as well, and
    /// explains the answers.
    /// </summary>
    /// <param name="resolver">The resolver to test.</param>
    /// <param name="request">The name and record types to query.</param>
    /// <param name="compareWith">An optional second resolver; differences in the answers are reported.</param>
    /// <param name="recursionRequested">
    /// Whether the queries asked for recursion (affects how a missing AA flag is reported).
    /// </param>
    /// <param name="cancellationToken">Cancels the queries.</param>
    /// <returns>The responses and findings.</returns>
    /// <exception cref="DnsInputException">The name is not valid, or no record type was chosen.</exception>
    public static async Task<DnsLookupResult> RunAsync(IDnsResolver resolver, DnsLookupRequest request, IDnsResolver? compareWith = null,
        bool recursionRequested = true, CancellationToken cancellationToken = default)
    {
        var (name, reverseOf) = ParseName(request.Name);
        var types = reverseOf is not null ? [DnsRecordType.PTR] : request.Types.Distinct().ToList();
        if (types.Count == 0)
        {
            throw new DnsInputException("Choose a record type.");
        }

        var queries = types.Select(t => resolver.QueryAsync(name, t, cancellationToken)).ToList();
        var comparisons = compareWith is null ? [] : types.Select(t => compareWith.QueryAsync(name, t, cancellationToken)).ToList();
        var responses = await Task.WhenAll(queries).ConfigureAwait(false);
        var compared = await Task.WhenAll(comparisons).ConfigureAwait(false);

        var findings = Evaluate(name, responses, recursionRequested);
        if (compareWith is not null)
        {
            findings.AddRange(Compare(responses, compared, resolver.ServerDescription, compareWith.ServerDescription));
        }

        return new DnsLookupResult
        {
            QueryName = name,
            ReverseOf = reverseOf,
            Server = resolver.ServerDescription,
            Responses = responses,
            ComparisonServer = compareWith?.ServerDescription,
            ComparisonResponses = compared,
            Findings = findings,
        };
    }

    /// <summary>
    /// Normalizes the name to look up; an IP address becomes its reverse (PTR) name, and the host of a pasted URL or
    /// the domain of an e-mail address is used.
    /// </summary>
    /// <param name="input">The name, IP address, URL or e-mail address as typed.</param>
    /// <returns>The name to query, and the IP address when it is a reverse lookup.</returns>
    /// <exception cref="DnsInputException">The name is empty or not a valid DNS name.</exception>
    public static (string Name, IPAddress? ReverseOf) ParseName(string input)
    {
        var text = (input ?? string.Empty).Trim();
        if (DnsServerAddress.TryParseAddress(text.Trim('[', ']'), out var address))
        {
            return (DnsNames.ReverseName(address), address);
        }

        // Accept a pasted URL or e-mail address.
        if (Uri.TryCreate(text, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https" && !string.IsNullOrEmpty(uri.Host))
        {
            text = uri.Host;
        }
        else if (text.Contains('@'))
        {
            text = text[(text.LastIndexOf('@') + 1)..];
        }

        // The host of "https://192.0.2.1/" or "https://[2001:db8::1]/" (brackets kept by Uri.Host) is an address too.
        if (DnsServerAddress.TryParseAddress(text.Trim('[', ']'), out address))
        {
            return (DnsNames.ReverseName(address), address);
        }

        return (DnsNames.Normalize(text), null);
    }

    /// <summary>
    /// Explains each response (answers, empty answers, referrals and errors), then the flags of the first answered
    /// query and any truncation.
    /// </summary>
    private static List<Finding> Evaluate(string name, IReadOnlyList<DnsResponse> responses, bool recursionRequested)
    {
        var findings = new List<Finding>();
        if (responses.FirstOrDefault(r => r.Status == DnsResponseStatus.NameError) is { } missing)
        {
            findings.Add(missing.MissingAliasTarget is { } target
                ? new Finding(Severity.Warning, FindingCode.DnsNameNotFound, $"{name} is an alias for {target}, which does not exist (NXDOMAIN)",
                    $"{missing.Server} has a CNAME record for {name}, but nothing for the name it leads to. Point the CNAME at a name that exists, or remove it: " +
                    "if it points to a cloud service you no longer use, someone else may be able to register that name and answer for yours.")
                : new Finding(Severity.Warning, FindingCode.DnsNameNotFound, $"{name} does not exist (NXDOMAIN)",
                    $"{missing.Server} says there are no records of any type for this name. Check the spelling, or that the record has been created in the right zone."));
        }

        foreach (var response in responses)
        {
            var type = DnsNames.TypeName(response.QueryType);
            switch (response.Status)
            {
                case DnsResponseStatus.NoError when response.AnswersOf(response.QueryType).Any() || response.QueryType == DnsRecordType.ANY && response.Answers.Count > 0:
                    var count = response.QueryType == DnsRecordType.ANY ? response.Answers.Count : response.AnswersOf(response.QueryType).Count();
                    var alias = response.AliasChain.Count > 0 ? $" via CNAME {string.Join(" → ", response.AliasChain.Select(c => c.Target))}" : string.Empty;
                    findings.Add(new Finding(Severity.Ok, FindingCode.DnsAnswer, $"{type}: {Plural(count, "record")}{alias}",
                        $"Answered by {response.Server} in {Milliseconds(response.Elapsed)}.{(response.AuthenticData ? " The server says it validated the answer with DNSSEC (AD flag)." : string.Empty)}"));
                    break;
                case DnsResponseStatus.NoError when response.AliasChain.Count > 0:
                    findings.Add(new Finding(Severity.Info, FindingCode.DnsNoRecords, $"{type}: alias only, no {type} records",
                        $"The name is an alias (CNAME → {response.AliasChain[^1].Target}), and the target has no {type} records."));
                    break;
                case DnsResponseStatus.NoError when !recursionRequested && !response.Authoritative && response.Authority.Any(r => r.Type == DnsRecordType.NS):
                    findings.Add(new Finding(Severity.Info, FindingCode.DnsNotAuthoritative, $"{type}: referral to other name servers",
                        $"{response.Server} isn't authoritative for this name and points to: {string.Join(", ", response.Authority.Where(r => r.Type == DnsRecordType.NS).Select(r => r.Target).Distinct())}."));
                    break;
                case DnsResponseStatus.NoError:
                    findings.Add(new Finding(Severity.Info, FindingCode.DnsNoRecords, $"{type}: no records",
                        $"The name exists, but has no {type} records (NOERROR with an empty answer)."));
                    break;
                case DnsResponseStatus.NameError:
                    break;
                case DnsResponseStatus.ServerFailure:
                    findings.Add(new Finding(Severity.Error, FindingCode.DnsServerFailure, $"{type}: server failure (SERVFAIL)",
                        $"{response.Server} could not get an answer. Common causes: a DNSSEC validation failure, a broken delegation, or the zone's name servers are unreachable."));
                    break;
                case DnsResponseStatus.Refused:
                    findings.Add(new Finding(Severity.Error, FindingCode.DnsRefused, $"{type}: query refused (REFUSED)",
                        $"{response.Server} won't answer: it isn't authoritative for this name and doesn't offer recursion to this computer."));
                    break;
                case DnsResponseStatus.Timeout or DnsResponseStatus.NetworkError:
                    findings.Add(new Finding(Severity.Error, FindingCode.DnsNoResponse, $"{type}: no response",
                        $"{response.Error}. Check the server address, and that UDP and TCP port 53 are allowed through firewalls."));
                    break;
                default:
                    findings.Add(new Finding(Severity.Error, FindingCode.DnsQueryError, $"{type}: {response.StatusText}",
                        $"{response.Server} answered with response code {response.StatusText}."));
                    break;
            }
        }

        var answered = responses.Where(r => r.Responded).ToList();
        if (answered.Count > 0)
        {
            var first = answered[0];
            if (!recursionRequested)
            {
                findings.Add(first.Authoritative
                    ? new Finding(Severity.Ok, FindingCode.DnsAuthoritative, "Authoritative answer",
                        $"{first.Server} is authoritative for {name} (AA flag set).")
                    : new Finding(Severity.Warning, FindingCode.DnsNotAuthoritative, "Not an authoritative answer",
                        $"Recursion was turned off, but {first.Server} isn't authoritative for {name} (AA flag not set). It is not one of the zone's name servers, or the zone isn't loaded on it."));
            }
            else if (!first.RecursionAvailable && !first.Authoritative)
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.DnsRecursionUnavailable, "Server doesn't offer recursion",
                    $"{first.Server} doesn't resolve names for clients (RA flag not set). It can only answer for zones it hosts."));
            }

            if (answered.Any(r => r.Truncated))
            {
                findings.Add(new Finding(Severity.Info, FindingCode.DnsTruncated, "Answer was truncated over UDP",
                    "The UDP response was too large; the query was repeated over TCP. Make sure TCP port 53 is open to this server."));
            }
        }

        return findings;
    }

    /// <summary>
    /// Compares the answers of two servers record type by record type, ignoring TTLs, and reports the types the other
    /// server didn't answer.
    /// </summary>
    private static IEnumerable<Finding> Compare(IReadOnlyList<DnsResponse> primary, IReadOnlyList<DnsResponse> other, string primaryServer, string otherServer)
    {
        var unanswered = other.Where(r => !r.Responded).ToList();
        if (unanswered.Count > 0)
        {
            var types = unanswered.Count == other.Count ? string.Empty : $" for {string.Join(", ", unanswered.Select(r => DnsNames.TypeName(r.QueryType)))}";
            yield return new Finding(Severity.Warning, FindingCode.DnsNoResponse, $"No answer from {otherServer}{types}",
                $"{unanswered[0].Error}. These answers could not be compared.");
        }

        var differences = new List<string>();
        for (var i = 0; i < primary.Count && i < other.Count; i++)
        {
            var a = primary[i];
            var b = other[i];
            var type = DnsNames.TypeName(a.QueryType);
            if (!a.Responded || !b.Responded)
            {
                continue;
            }

            if (a.Status != b.Status)
            {
                differences.Add($"{type}: {a.StatusText} vs {b.StatusText}");
                continue;
            }

            var setA = AnswerSet(a);
            var setB = AnswerSet(b);
            var onlyA = setA.Where(r => !setB.ContainsKey(r.Key)).Select(r => r.Value).ToList();
            var onlyB = setB.Where(r => !setA.ContainsKey(r.Key)).Select(r => r.Value).ToList();
            if (onlyA.Count > 0 || onlyB.Count > 0)
            {
                var parts = new List<string>();
                if (onlyA.Count > 0)
                {
                    parts.Add($"only from {primaryServer}: {string.Join("; ", onlyA)}");
                }

                if (onlyB.Count > 0)
                {
                    parts.Add($"only from {otherServer}: {string.Join("; ", onlyB)}");
                }

                differences.Add($"{type}: {string.Join(" · ", parts)}");
            }
        }

        var comparable = primary.Zip(other).Count(p => p.First.Responded && p.Second.Responded);
        if (comparable == 0)
        {
            yield break;
        }

        yield return differences.Count == 0
            ? new Finding(Severity.Ok, FindingCode.DnsAnswersMatch, $"Same answers as {otherServer}",
                $"Every record set {(comparable == primary.Count ? string.Empty : "both servers returned ")}matches what {otherServer} returns (TTLs are ignored).")
            : new Finding(Severity.Warning, FindingCode.DnsAnswersDiffer, $"Different answers from {otherServer}",
                string.Join("\n", differences) + "\nThis is expected while a change is propagating (until the old TTL expires), with " +
                "geo / load-balanced DNS, or when the servers host different copies of the zone.");
    }

    /// <summary>
    /// Returns the answer records of the requested type and any CNAME records (all answers for ANY), as text without
    /// TTLs, keyed by the text to compare. Host names are compared ignoring case; other data isn't, because e.g. the
    /// base64 keys in TXT (DKIM) and DNSKEY records are case-sensitive.
    /// </summary>
    private static Dictionary<string, string> AnswerSet(DnsResponse response) =>
        response.Answers.Where(r => response.QueryType == DnsRecordType.ANY || r.Type == response.QueryType || r.Type == DnsRecordType.CNAME)
            .Select(r => (Text: $"{r.TypeName} {r.Data}", IsHostName: r.Type is DnsRecordType.CNAME or DnsRecordType.NS or DnsRecordType.PTR
                or DnsRecordType.MX or DnsRecordType.SRV or DnsRecordType.SOA))
            .DistinctBy(r => r.IsHostName ? r.Text.ToLowerInvariant() : r.Text, StringComparer.Ordinal)
            .ToDictionary(r => r.IsHostName ? r.Text.ToLowerInvariant() : r.Text, r => r.Text, StringComparer.Ordinal);

    /// <summary>Formats the result as dig-like text, for copying into a ticket or e-mail.</summary>
    /// <param name="result">The lookup result.</param>
    /// <returns>The text, one line per record and finding.</returns>
    public static string ToText(DnsLookupResult result)
    {
        var text = new StringBuilder();
        text.AppendLine(CultureInfo.InvariantCulture, $"; CertCheck DNS lookup: {result.QueryName}{(result.ReverseOf is null ? string.Empty : $" (reverse of {result.ReverseOf})")}");
        text.AppendLine(CultureInfo.InvariantCulture, $"; Server: {result.Server}");
        foreach (var response in result.Responses)
        {
            AppendResponse(text, response);
        }

        if (result.ComparisonServer is not null)
        {
            text.AppendLine().AppendLine(CultureInfo.InvariantCulture, $"; Compared with: {result.ComparisonServer}");
            foreach (var response in result.ComparisonResponses)
            {
                AppendResponse(text, response);
            }
        }

        if (result.Findings.Count > 0)
        {
            text.AppendLine().AppendLine("; Findings");
            foreach (var finding in result.Findings)
            {
                text.AppendLine(CultureInfo.InvariantCulture, $";   [{finding.Severity}] {finding.Title}");
            }
        }

        return text.ToString();
    }

    /// <summary>
    /// Appends one response: a line with its status, flags, time and server, then its record sections.
    /// </summary>
    private static void AppendResponse(StringBuilder text, DnsResponse response)
    {
        text.AppendLine();
        text.AppendLine(CultureInfo.InvariantCulture, $";; {response.QueryName} {DnsNames.TypeName(response.QueryType)} — {response.StatusText}, {FlagsText(response)}, {Milliseconds(response.Elapsed)} from {response.Server}");
        if (response.Error is not null)
        {
            text.AppendLine(CultureInfo.InvariantCulture, $";; {response.Error}");
        }

        AppendSection(text, "ANSWER", response.Answers);
        AppendSection(text, "AUTHORITY", response.Authority);
        AppendSection(text, "ADDITIONAL", response.Additional);
    }

    /// <summary>Appends one record section in zone-file columns, or nothing when the section is empty.</summary>
    private static void AppendSection(StringBuilder text, string title, IReadOnlyList<DnsRecord> records)
    {
        if (records.Count == 0)
        {
            return;
        }

        text.AppendLine(CultureInfo.InvariantCulture, $";; {title} SECTION:");
        var width = Math.Min(48, records.Max(r => r.Name.Length + 1));
        foreach (var record in records)
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"{(record.Name + ".").PadRight(width)} {record.Ttl,7} IN {record.TypeName,-6} {record.Data}");
        }
    }

    /// <summary>Formats the header flags of a response in dig notation, e.g. "flags: qr rd ra ad".</summary>
    /// <param name="response">The response.</param>
    /// <returns>The flags, or "no response" when the server didn't answer.</returns>
    public static string FlagsText(DnsResponse response)
    {
        if (!response.Responded)
        {
            return "no response";
        }

        var flags = new List<string> { "qr" };
        if (response.Authoritative)
        {
            flags.Add("aa");
        }

        if (response.Truncated)
        {
            flags.Add("tc");
        }

        if (response.RecursionDesired)
        {
            flags.Add("rd");
        }

        if (response.RecursionAvailable)
        {
            flags.Add("ra");
        }

        if (response.AuthenticData)
        {
            flags.Add("ad");
        }

        return "flags: " + string.Join(' ', flags);
    }

    /// <summary>Formats a duration in whole milliseconds, e.g. "42 ms".</summary>
    /// <param name="elapsed">The duration.</param>
    /// <returns>The formatted duration.</returns>
    public static string Milliseconds(TimeSpan elapsed) => $"{elapsed.TotalMilliseconds.ToString("0", CultureInfo.InvariantCulture)} ms";

    /// <summary>Formats a count with a noun, adding "s" unless the count is 1, e.g. "3 records".</summary>
    /// <param name="count">The count.</param>
    /// <param name="noun">The noun in the singular.</param>
    /// <returns>The count followed by the noun.</returns>
    internal static string Plural(int count, string noun) => count == 1 ? $"1 {noun}" : $"{count.ToString(CultureInfo.InvariantCulture)} {noun}s";
}
