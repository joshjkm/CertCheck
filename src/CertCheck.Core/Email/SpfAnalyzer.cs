using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using CertCheck.Core.Analysis;
using CertCheck.Core.Dns;

namespace CertCheck.Core.Email;

/// <summary>One term of an SPF record.</summary>
/// <param name="Raw">The term as written.</param>
/// <param name="Qualifier">The qualifier, <c>+</c>, <c>-</c>, <c>~</c> or <c>?</c> (mechanisms only).</param>
/// <param name="Name">The mechanism or modifier name, lower-case, e.g. <c>include</c> or <c>redirect</c>.</param>
/// <param name="Argument">The domain or address after <c>:</c> or <c>=</c>, without a CIDR suffix.</param>
/// <param name="IsModifier">True for a modifier (<c>name=value</c>), false for a mechanism.</param>
public sealed record SpfTerm(string Raw, char Qualifier, string Name, string? Argument, bool IsModifier)
{
    /// <summary>
    /// Gets a value indicating whether the term costs a DNS lookup (RFC 7208 §4.6.4). A modifier named like a mechanism
    /// (<c>include=…</c>) is an unknown modifier, which receivers ignore (RFC 7208 §6).
    /// </summary>
    public bool CountsAsLookup => IsModifier ? Name == "redirect" : Name is "include" or "a" or "mx" or "ptr" or "exists";

    /// <summary>
    /// Gets a value indicating whether the term has a prefix length of 0 (<c>ip4:0.0.0.0/0</c>, <c>a//0</c>), which
    /// matches every address of the family.
    /// </summary>
    public bool MatchesEveryAddress => !IsModifier && Name is "ip4" or "ip6" or "a" or "mx" &&
        Raw.Split('/').Skip(1).Any(p => int.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out var length) && length == 0);
}

/// <summary>
/// Checks a domain's SPF record (RFC 7208): finds it, checks its syntax, follows <c>include:</c> and <c>redirect=</c>
/// to count DNS lookups (the limit is 10, of which 2 may find nothing), and rates the final <c>all</c>.
/// </summary>
/// <param name="resolver">Resolves the SPF records.</param>
public sealed partial class SpfAnalyzer(IDnsResolver resolver)
{
    /// <summary>The most terms needing DNS lookups an SPF evaluation may use (RFC 7208 §4.6.4).</summary>
    public const int LookupLimit = 10;

    /// <summary>The most lookups that may find nothing ("void lookups", RFC 7208 §4.6.4).</summary>
    public const int VoidLookupLimit = 2;

    /// <summary>How deep nested includes and redirects are followed.</summary>
    private const int MaxDepth = 10;

    private static readonly HashSet<string> KnownMechanisms = ["all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"];

    /// <summary>
    /// Returns whether a TXT string is an SPF record: it begins with <c>v=spf1</c>, followed by a space or nothing.
    /// </summary>
    /// <param name="text">The TXT string.</param>
    /// <returns>True for an SPF record.</returns>
    public static bool IsSpfRecord(string text) =>
        text.StartsWith("v=spf1", StringComparison.OrdinalIgnoreCase) && (text.Length == 6 || text[6] == ' ');

    /// <summary>Parses the terms of a record (after <c>v=spf1</c>), collecting syntax errors.</summary>
    /// <param name="record">The SPF record.</param>
    /// <returns>The terms, and the syntax errors as sentences.</returns>
    public static (List<SpfTerm> Terms, List<string> Errors) Parse(string record)
    {
        var terms = new List<SpfTerm>();
        var errors = new List<string>();
        var parts = record.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        foreach (var raw in parts.Skip(1))
        {
            var equals = raw.IndexOf('=');
            var colon = raw.IndexOf(':');
            if (equals > 0 && (colon < 0 || equals < colon) && char.IsAsciiLetter(raw[0]))
            {
                var name = raw[..equals].ToLowerInvariant();
                var value = raw[(equals + 1)..];
                if (name is "redirect" or "exp")
                {
                    if (terms.Any(t => t.IsModifier && t.Name == name))
                    {
                        errors.Add($"'{name}=' appears more than once.");
                    }

                    if (!ValidDomainSpec(value))
                    {
                        errors.Add($"'{raw}' does not name a valid domain.");
                    }
                }

                terms.Add(new SpfTerm(raw, '+', name, value, IsModifier: true));
                continue;
            }

            var qualifier = raw[0] is '+' or '-' or '~' or '?' ? raw[0] : '+';
            var body = raw[0] is '+' or '-' or '~' or '?' ? raw[1..] : raw;
            var end = body.IndexOfAny([':', '/']);
            var mechanism = (end < 0 ? body : body[..end]).ToLowerInvariant();
            var rest = end < 0 ? string.Empty : body[end..];
            string? argument = rest.StartsWith(':') ? rest[1..] : null;
            string? cidr = null;
            if (argument is not null && mechanism is "a" or "mx" or "ip4" or "ip6" && argument.IndexOf('/', argument.LastIndexOf('}') + 1) is var slash and >= 0)
            {
                cidr = argument[slash..];
                argument = argument[..slash];
            }
            else if (argument is null && rest.StartsWith('/'))
            {
                cidr = rest;
            }

            if (!KnownMechanisms.Contains(mechanism))
            {
                errors.Add($"'{raw}' is not an SPF mechanism. Receivers reject the whole record (permerror).");
                continue;
            }

            var error = mechanism switch
            {
                "all" when rest.Length > 0 => $"'{raw}': 'all' takes no argument.",
                "include" or "exists" when string.IsNullOrEmpty(argument) => $"'{raw}' needs a domain, e.g. {mechanism}:_spf.example.com.",
                "include" or "exists" or "a" or "mx" or "ptr" when argument is not null && !ValidDomainSpec(argument) => $"'{raw}' does not name a valid domain.",
                "ptr" when cidr is not null => $"'{raw}': 'ptr' takes no prefix length.",
                "ip4" when argument is null || !IsAddress(argument, AddressFamily.InterNetwork) => $"'{raw}' is not a valid IPv4 address or range.",
                "ip6" when argument is null || !IsAddress(argument, AddressFamily.InterNetworkV6) => $"'{raw}' is not a valid IPv6 address or range.",
                _ when cidr is not null && !ValidCidr(cidr, mechanism) => $"'{raw}' has an invalid prefix length.",
                _ => null,
            };

            if (error is not null)
            {
                errors.Add(error);
            }

            if (mechanism is "include" or "exists" && string.IsNullOrEmpty(argument))
            {
                continue; // Nothing to look up; reported above.
            }

            terms.Add(new SpfTerm(raw, qualifier, mechanism, argument, IsModifier: false));
        }

        return (terms, errors);
    }

    /// <summary>Returns whether text is an IP address of the given family.</summary>
    private static bool IsAddress(string text, AddressFamily family) =>
        DnsServerAddress.TryParseAddress(text, out var address) && address.AddressFamily == family;

    /// <summary>Returns whether a CIDR suffix is valid for the mechanism.</summary>
    private static bool ValidCidr(string cidr, string mechanism)
    {
        // a and mx allow "/24", "//64" or "/24//64"; ip4 allows "/0" to "/32"; ip6 allows "/0" to "/128".
        var parts = cidr.Split('/');
        bool InRange(string s, int max) => int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n <= max;
        return mechanism switch
        {
            "ip4" => parts.Length == 2 && InRange(parts[1], 32),
            "ip6" => parts.Length == 2 && InRange(parts[1], 128),
            _ => cidr switch
            {
                _ when parts.Length == 2 => InRange(parts[1], 32),
                _ when parts.Length == 3 && parts[1].Length == 0 => InRange(parts[2], 128),
                _ when parts.Length == 4 && parts[2].Length == 0 => InRange(parts[1], 32) && InRange(parts[3], 128),
                _ => false,
            },
        };
    }

    /// <summary>
    /// Matches text whose every <c>%</c> starts a valid macro (RFC 7208 §7.1); the letters c, r and t are only allowed in
    /// the text <c>exp=</c> points to.
    /// </summary>
    [GeneratedRegex(@"^(?:[!-$&-~]|%[%_-]|%\{[slodiphv](?:0*[1-9][0-9]*)?r?[.+,/_=-]*\})+$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MacroString();

    /// <summary>Returns whether text is a valid domain for a mechanism or modifier (valid macros are accepted).</summary>
    private static bool ValidDomainSpec(string text)
    {
        if (text.Contains('%'))
        {
            return MacroString().IsMatch(text); // Expanded by the receiver.
        }

        try
        {
            DnsNames.Normalize(text);
            return text.Contains('.');
        }
        catch (DnsInputException)
        {
            return false;
        }
    }

    /// <summary>Finds and checks the domain's SPF record, following its includes and redirect.</summary>
    /// <param name="domain">The mail domain.</param>
    /// <param name="cancellationToken">Cancels the lookups.</param>
    /// <returns>The SPF section of the report.</returns>
    public async Task<EmailCheckSection> AnalyzeAsync(string domain, CancellationToken cancellationToken)
    {
        var response = await resolver.QueryAsync(domain, DnsRecordType.TXT, cancellationToken).ConfigureAwait(false);
        var section = new EmailCheckSection
        {
            Title = "SPF",
            Purpose = "Which servers may send mail for the domain",
            QueriedName = $"{domain} (TXT)",
            Summary = "Not checked",
            Findings = [],
        };

        if (EmailChecker.LookupFailure(response, "SPF") is { } failure)
        {
            return section with { Summary = "Lookup failed", Findings = [failure] };
        }

        var records = response.TxtStrings().Where(IsSpfRecord).ToList();
        if (records.Count == 0)
        {
            var indented = response.TxtStrings().Where(t => IsSpfRecord(t.TrimStart())).ToList();
            if (indented.Count > 0)
            {
                return section with
                {
                    Summary = "Invalid",
                    Records = indented,
                    Findings =
                    [
                        new Finding(Severity.Error, FindingCode.SpfSyntaxError, "SPF record starts with a space",
                            "Receivers only use a TXT record that begins with \"v=spf1\" (RFC 7208 §4.5), so this one is ignored, as if the domain had no SPF record. Remove the space."),
                    ],
                };
            }

            return section with
            {
                Summary = "Not found",
                Findings =
                [
                    new Finding(Severity.Warning, FindingCode.SpfMissing, "No SPF record",
                        $"Receivers can't tell which servers may send mail as @{domain}, so spoofed mail is harder to reject and legitimate mail is more " +
                        $"likely to be marked as spam. Publish a TXT record at {domain} listing your mail services, e.g. \"v=spf1 include:spf.protection.outlook.com -all\" " +
                        "for Microsoft 365, or \"v=spf1 -all\" if the domain never sends mail."),
                ],
            };
        }

        if (records.Count > 1)
        {
            return section with
            {
                Summary = $"{records.Count} records",
                Records = records,
                Findings =
                [
                    new Finding(Severity.Error, FindingCode.SpfMultiple, $"{records.Count} SPF records",
                        "A domain may have only one SPF record; with more, receivers treat SPF as broken (permerror) and every message fails. " +
                        "Merge them into one record (combine the include: and ip4: terms, keep one \"all\" at the end)."),
                ],
            };
        }

        var state = new EvaluationState();
        var root = records[0];
        var (allQualifier, open, redirectUnknown) = await EvaluateAsync(domain, root, "", 0, state, cancellationToken).ConfigureAwait(false);
        var findings = state.Findings;

        if (state.Lookups > LookupLimit)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.SpfTooManyLookups, $"Too many DNS lookups: {state.Lookups} of {LookupLimit}",
                "SPF allows at most 10 terms that need DNS lookups (include, a, mx, ptr, exists, redirect), counting every nested include. " +
                "Beyond that, receivers stop with permerror and SPF fails for all mail. Remove unused includes, replace a / mx with ip4: / ip6: ranges, " +
                "or ask a provider for a flatter include."));
        }

        if (state.Voids.Count > VoidLookupLimit)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.SpfTooManyVoidLookups, $"Too many DNS lookups that find nothing: {state.Voids.Count} of {VoidLookupLimit}",
                $"The names in these terms don't exist or have no matching records: {string.Join(", ", state.Voids)}. SPF allows 2 such lookups (RFC 7208 §4.6.4); " +
                "receivers that apply the limit stop with permerror, and SPF fails for the mail that gets that far in the record. Remove the terms, or fix their names."));
        }

        if (open is not null)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.SpfPermissiveAll, $"\"{open.Term}\" allows {open.Who} in the world",
                $"{open.Why}, so {open.Who} passes SPF for this domain, whatever the record ends with. " +
                "List only the servers that send mail for the domain, or remove the term."));
        }

        switch (allQualifier)
        {
            case '+':
                findings.Add(new Finding(Severity.Error, FindingCode.SpfPermissiveAll, "\"+all\" allows every server in the world",
                    "The record ends with +all, which tells receivers that any server may send mail as this domain. Use -all (or ~all) instead."));
                break;
            case '?':
                findings.Add(new Finding(Severity.Warning, FindingCode.SpfNeutralAll, "\"?all\" makes SPF neutral",
                    "Mail from servers not listed gets no SPF verdict at all, so SPF offers no protection. End the record with -all or ~all."));
                break;
            case '~':
                findings.Add(new Finding(Severity.Info, FindingCode.SpfSoftFailAll, "Ends with ~all (soft fail)",
                    "Mail from servers not listed is accepted but marked as suspicious. This is common and fine together with an enforced DMARC policy; " +
                    "-all (hard fail) is stricter."));
                break;
            case '-':
                break;
            case null when redirectUnknown:
                // The redirect= target decides, and adding "all" would switch it off. Why it isn't known is reported already.
                break;
            default:
                findings.Add(new Finding(Severity.Warning, FindingCode.SpfNoAll, "No \"all\" at the end",
                    "Without -all or ~all, mail from servers that aren't listed gets a neutral result. Add -all (or ~all) as the last term."));
                break;
        }

        if (findings.All(f => f.Severity < Severity.Error))
        {
            findings.Insert(0, new Finding(Severity.Ok, FindingCode.SpfValid, "SPF record is valid",
                $"Uses {state.Lookups} of the {LookupLimit} DNS lookups SPF allows{(allQualifier == '-' ? ", and ends with -all (hard fail)" : string.Empty)}."));
        }

        var summary = (allQualifier is null ? (redirectUnknown ? "redirect" : "no all") : allQualifier + "all") + $" · {state.Lookups}/{LookupLimit} lookups";
        return section with
        {
            Summary = summary,
            Records = records,
            Tree = state.Tree,
            Details =
            [
                new ReportRow("DNS lookups", $"{state.Lookups} of {LookupLimit}"),
                new ReportRow("Includes", state.Includes == 0 ? "None" : state.Includes.ToString(CultureInfo.InvariantCulture)),
                new ReportRow("Default result", allQualifier switch
                {
                    '-' => "Fail (-all)",
                    '~' => "Soft fail (~all)",
                    '?' => "Neutral (?all)",
                    '+' => "Pass (+all)",
                    null when redirectUnknown => "Unknown (set by redirect=, which couldn't be followed)",
                    _ => "Neutral (no all)",
                }),
            ],
            Findings = findings,
        };
    }

    /// <summary>The state shared by the evaluation of a record and everything it includes.</summary>
    private sealed class EvaluationState
    {
        /// <summary>The DNS lookups counted so far.</summary>
        public int Lookups;
        /// <summary>The terms found so far whose lookup finds nothing, with the record's domain for an included one.</summary>
        public readonly List<string> Voids = [];
        /// <summary>The <c>include:</c> mechanisms followed so far.</summary>
        public int Includes;
        /// <summary>The domains on the current include path, to detect loops.</summary>
        public readonly HashSet<string> Visited = new(StringComparer.OrdinalIgnoreCase);
        /// <summary>The include tree, as indented lines.</summary>
        public readonly List<string> Tree = [];
        /// <summary>The findings so far.</summary>
        public readonly List<Finding> Findings = [];
        /// <summary>Whether the <c>ptr</c> finding was added, so that it is added only once.</summary>
        public bool PtrReported;
        /// <summary>Whether the macro finding was added, so that it is added only once.</summary>
        public bool MacroReported;
    }

    /// <summary>What a record gives servers that it doesn't mean to list.</summary>
    /// <param name="All">The effective <c>all</c> qualifier, or null when there is none.</param>
    /// <param name="Open">The first term before <c>all</c> that gives everyone a pass, or null when none does.</param>
    /// <param name="RedirectUnknown">True when a <c>redirect=</c> that couldn't be followed decides instead of <c>all</c>.</param>
    private readonly record struct Evaluation(char? All, OpenTerm? Open, bool RedirectUnknown = false);

    /// <summary>A term that gives everyone a pass.</summary>
    /// <param name="Term">The term as written.</param>
    /// <param name="Who">Who passes, e.g. "every IPv4 server".</param>
    /// <param name="Why">Why, as a clause that starts a sentence.</param>
    private sealed record OpenTerm(string Term, string Who, string Why);

    /// <summary>Evaluates a record, following its includes and its redirect.</summary>
    /// <returns>The effective <c>all</c> qualifier, and the term that lets everyone in, if any.</returns>
    private async Task<Evaluation> EvaluateAsync(string domain, string record, string via, int depth, EvaluationState state, CancellationToken cancellationToken)
    {
        state.Visited.Add(domain);
        try
        {
            var (terms, errors) = Parse(record);
            var mechanisms = terms.Where(t => !t.IsModifier).ToList();
            var all = mechanisms.FirstOrDefault(t => t.Name == "all");

            // Receivers stop at "all": the terms after it, and redirect=, are never looked up.
            var reached = mechanisms.TakeWhile(t => t.Name != "all").ToList();
            var own = reached.Count(t => t.CountsAsLookup) + (all is null ? terms.Count(t => t.IsModifier && t.CountsAsLookup) : 0);
            state.Lookups += own;
            if (state.Lookups <= LookupLimit * 2)
            {
                var voids = await VoidTermsAsync(domain, reached, cancellationToken).ConfigureAwait(false);
                state.Voids.AddRange(voids.Select(v => depth == 0 ? v : $"{v} (in {domain})"));
            }

            var indent = new string(' ', depth * 2);
            state.Tree.Add($"{indent}{(via.Length == 0 ? domain : $"{via}{domain}")}  ({(own == 1 ? "1 lookup" : $"{own} lookups")})");
            state.Tree.Add($"{indent}  {record}");

            foreach (var error in errors)
            {
                state.Findings.Add(new Finding(Severity.Error, FindingCode.SpfSyntaxError, depth == 0 ? "SPF syntax error" : $"SPF syntax error in {domain}", error));
            }

            foreach (var term in terms.Where(t => t.IsModifier && KnownMechanisms.Contains(t.Name)))
            {
                var meant = term.Name == "all" ? "-all" : $"{term.Name}:{term.Argument}";
                state.Findings.Add(new Finding(Severity.Warning, FindingCode.SpfSyntaxError, $"'{term.Raw}' is ignored{(depth == 0 ? string.Empty : $" ({domain})")}",
                    $"'{term.Raw}' is not the {term.Name} mechanism: a term with '=' is a modifier, and receivers ignore modifiers they don't know. Did you mean {meant}?"));
            }

            if (all is not null && mechanisms.Count > reached.Count + 1)
            {
                state.Findings.Add(new Finding(Severity.Warning, FindingCode.SpfSyntaxError, $"Terms after \"all\" are never used{(depth == 0 ? string.Empty : $" ({domain})")}",
                    "Receivers stop at \"all\", so anything after it is ignored. Move \"all\" to the end."));
            }

            if (!state.PtrReported && terms.Any(t => !t.IsModifier && t.Name == "ptr"))
            {
                state.PtrReported = true;
                state.Findings.Add(new Finding(Severity.Warning, FindingCode.SpfPtr, "Uses the \"ptr\" mechanism",
                    $"ptr is slow, unreliable and deprecated (RFC 7208 §5.5); some receivers ignore it. Replace it with ip4: / ip6: ranges{(depth == 0 ? string.Empty : $" (in {domain})")}."));
            }

            if (!state.MacroReported && terms.FirstOrDefault(t => t.Argument?.Contains('%') == true) is { } macro)
            {
                state.MacroReported = true;
                state.Findings.Add(new Finding(Severity.Info, FindingCode.SpfMacros, "Uses SPF macros",
                    $"{macro.Raw}{(depth == 0 ? string.Empty : $" (in {domain})")} is expanded by the receiver for each message, so it can't be checked here. " +
                    "Lookups behind include: or redirect= macros aren't counted."));
            }

            var redirect = terms.FirstOrDefault(t => t.IsModifier && t.Name == "redirect");
            if (redirect is not null && all is not null && depth == 0)
            {
                state.Findings.Add(new Finding(Severity.Warning, FindingCode.SpfRedirectIgnored, "redirect= is ignored because the record has \"all\"",
                    "When a record has an \"all\" mechanism, receivers never follow redirect=. Remove one of them."));
            }

            OpenTerm? open = null;
            foreach (var term in reached)
            {
                var openTerm = term.MatchesEveryAddress ? OpenRange(term) : null;
                if (term.Name == "include" && !string.IsNullOrEmpty(term.Argument))
                {
                    state.Includes++;
                    var included = await FollowAsync(domain, term.Argument, "include:", depth, state, cancellationToken).ConfigureAwait(false);
                    openTerm = included switch
                    {
                        { All: '+' } => new OpenTerm(term.Raw, "every server", $"The SPF record of {term.Argument} ends with +all"),
                        { Open: { } inner } => new OpenTerm(term.Raw, inner.Who, $"The SPF record of {term.Argument} has \"{inner.Term}\""),
                        _ => null,
                    };
                }

                // Only a pass lets mail in.
                if (term.Qualifier == '+')
                {
                    open ??= openTerm;
                }
            }

            if (all is not null)
            {
                return new Evaluation(all.Qualifier, open);
            }

            if (redirect?.Argument is { } target)
            {
                return await FollowAsync(domain, target, "redirect=", depth, state, cancellationToken).ConfigureAwait(false) is { } redirected
                    ? redirected with { Open = open ?? redirected.Open }
                    : new Evaluation(null, open, RedirectUnknown: true);
            }

            return new Evaluation(null, open);
        }
        finally
        {
            state.Visited.Remove(domain);
        }
    }

    /// <summary>
    /// Returns the <c>a</c>, <c>mx</c> and <c>exists</c> terms whose lookup finds nothing, whatever the sender's address. A
    /// lookup that fails isn't one of them, and terms with macros can't be looked up here.
    /// </summary>
    private async Task<List<string>> VoidTermsAsync(string domain, List<SpfTerm> terms, CancellationToken cancellationToken)
    {
        var lookups = terms.Where(t => t.Name is "a" or "mx" or "exists" && t.Argument?.Contains('%') != true)
            .Select(async term =>
            {
                string name;
                try
                {
                    name = DnsNames.Normalize(term.Argument ?? domain);
                }
                catch (DnsInputException)
                {
                    return null; // Already reported as a syntax error.
                }

                if (term.Name == "a")
                {
                    // Receivers look up A or AAAA, depending on the sender: only a name without either is always void.
                    var addresses = await resolver.ResolveAddressesAsync(name, cancellationToken).ConfigureAwait(false);
                    return IsVoid(addresses.A) && IsVoid(addresses.Aaaa) ? term.Raw : null;
                }

                var type = term.Name == "mx" ? DnsRecordType.MX : DnsRecordType.A;
                return IsVoid(await resolver.QueryAsync(name, type, cancellationToken).ConfigureAwait(false)) ? term.Raw : null;
            }).ToList();
        return (await Task.WhenAll(lookups).ConfigureAwait(false)).OfType<string>().ToList();
    }

    /// <summary>Returns whether a query was answered with no records of its type: NXDOMAIN, or an empty answer.</summary>
    private static bool IsVoid(DnsResponse response) =>
        response.Status == DnsResponseStatus.NameError || (response.Status == DnsResponseStatus.NoError && !response.AnswersOf(response.QueryType).Any());

    /// <summary>Describes a term with a prefix length of 0.</summary>
    private static OpenTerm OpenRange(SpfTerm term)
    {
        // a and mx have the IPv6 length after "//": "a//0" and "mx/24//0", but "a/0//64" is open for IPv4.
        var family = term.Name == "ip6" || (term.Name is "a" or "mx" && term.Raw.EndsWith("//0", StringComparison.Ordinal)) ? "IPv6" : "IPv4";
        return new OpenTerm(term.Raw, $"every {family} server", $"A prefix length of 0 matches every {family} address");
    }

    /// <summary>
    /// Follows an <c>include:</c> or <c>redirect=</c> to the target's SPF record and evaluates it, unless it is a
    /// macro, a loop, too deep or beyond twice the lookup limit.
    /// </summary>
    /// <returns>The target's result, or null when it was not followed.</returns>
    private async Task<Evaluation?> FollowAsync(string parent, string target, string via, int depth, EvaluationState state, CancellationToken cancellationToken)
    {
        var indent = new string(' ', (depth + 1) * 2);
        if (target.Contains('%'))
        {
            state.Tree.Add($"{indent}{via}{target}  (macro, not followed)");
            return null;
        }

        string name;
        try
        {
            name = DnsNames.Normalize(target);
        }
        catch (DnsInputException)
        {
            return null; // Already reported as a syntax error.
        }

        if (state.Visited.Contains(name) || depth + 1 > MaxDepth || state.Lookups > LookupLimit * 2)
        {
            state.Tree.Add($"{indent}{via}{name}  (not followed{(state.Visited.Contains(name) ? ": already included" : string.Empty)})");
            if (state.Visited.Contains(name))
            {
                state.Findings.Add(new Finding(Severity.Error, FindingCode.SpfSyntaxError, $"SPF include loop at {name}",
                    $"{parent} includes {name}, which was already included. Receivers stop with permerror."));
            }

            return null;
        }

        var response = await resolver.QueryAsync(name, DnsRecordType.TXT, cancellationToken).ConfigureAwait(false);
        if (!response.Responded || response.Status is not (DnsResponseStatus.NoError or DnsResponseStatus.NameError))
        {
            state.Tree.Add($"{indent}{via}{name}  (lookup failed: {response.Describe()})");
            state.Findings.Add(new Finding(Severity.Warning, FindingCode.EmailLookupFailed, $"Could not look up {via}{name}",
                $"{response.Describe()}. Receivers that see the same will treat SPF as a temporary error."));
            return null;
        }

        var records = response.TxtStrings().Where(IsSpfRecord).ToList();
        if (records.Count != 1)
        {
            state.Tree.Add($"{indent}{via}{name}  ({(records.Count == 0 ? "no SPF record" : $"{records.Count} SPF records")})");
            var problem = records.Count > 0 ? "it has more than one SPF record"
                : response.MissingAliasTarget is { } missing ? $"it is an alias (CNAME) for {missing}, which doesn't exist"
                : response.Status == DnsResponseStatus.NameError ? "that name doesn't exist"
                : "it has no SPF record";
            state.Findings.Add(new Finding(Severity.Error, FindingCode.SpfIncludeMissing,
                records.Count == 0 ? $"{via}{name} has no SPF record" : $"{via}{name} has {records.Count} SPF records",
                $"{parent} refers to {name}, but {problem}. " +
                "Receivers stop with permerror and SPF fails. Check the provider's documentation for the correct include, or remove it."));
            return null;
        }

        return await EvaluateAsync(name, records[0], via, depth + 1, state, cancellationToken).ConfigureAwait(false);
    }
}
