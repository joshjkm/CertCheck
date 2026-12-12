using System.Globalization;
using System.Net;
using System.Net.Sockets;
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
}

/// <summary>
/// Checks a domain's SPF record (RFC 7208): finds it, checks its syntax, follows <c>include:</c> and <c>redirect=</c>
/// to count DNS lookups (the limit is 10), and rates the final <c>all</c>.
/// </summary>
/// <param name="resolver">Resolves the SPF records.</param>
public sealed class SpfAnalyzer(IDnsResolver resolver)
{
    /// <summary>The most terms needing DNS lookups an SPF evaluation may use (RFC 7208 §4.6.4).</summary>
    public const int LookupLimit = 10;

    /// <summary>How deep nested includes and redirects are followed.</summary>
    private const int MaxDepth = 10;

    private static readonly HashSet<string> KnownMechanisms = ["all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"];

    /// <summary>Returns whether a TXT string is an SPF record: <c>v=spf1</c> followed by a space or nothing.</summary>
    /// <param name="text">The TXT string.</param>
    /// <returns>True for an SPF record.</returns>
    public static bool IsSpfRecord(string text)
    {
        var trimmed = text.TrimStart();
        return trimmed.StartsWith("v=spf1", StringComparison.OrdinalIgnoreCase) && (trimmed.Length == 6 || trimmed[6] == ' ');
    }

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
            if (argument is not null && mechanism is "a" or "mx" or "ip4" or "ip6" && argument.IndexOf('/') is var slash and >= 0)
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

    /// <summary>Returns whether text is a valid domain for a mechanism or modifier (macros are accepted).</summary>
    private static bool ValidDomainSpec(string text)
    {
        if (text.Contains('%'))
        {
            return true; // Macro; expanded by the receiver.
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
        var allQualifier = await EvaluateAsync(domain, root, "", 0, state, cancellationToken).ConfigureAwait(false);
        var findings = state.Findings;

        if (state.Lookups > LookupLimit)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.SpfTooManyLookups, $"Too many DNS lookups: {state.Lookups} of {LookupLimit}",
                "SPF allows at most 10 terms that need DNS lookups (include, a, mx, ptr, exists, redirect), counting every nested include. " +
                "Beyond that, receivers stop with permerror and SPF fails for all mail. Remove unused includes, replace a / mx with ip4: / ip6: ranges, " +
                "or ask a provider for a flatter include."));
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

        var summary = (allQualifier is null ? "no all" : allQualifier + "all") + $" · {state.Lookups}/{LookupLimit} lookups";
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

    /// <summary>Evaluates a record, following its includes and its redirect.</summary>
    /// <returns>The effective <c>all</c> qualifier, or null when there is none.</returns>
    private async Task<char?> EvaluateAsync(string domain, string record, string via, int depth, EvaluationState state, CancellationToken cancellationToken)
    {
        state.Visited.Add(domain);
        try
        {
            var (terms, errors) = Parse(record);
            var own = terms.Count(t => t.CountsAsLookup && !(t.Name == "redirect" && terms.Any(a => !a.IsModifier && a.Name == "all")));
            state.Lookups += own;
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

            var all = terms.FirstOrDefault(t => !t.IsModifier && t.Name == "all");
            if (all is not null && terms.IndexOf(all) < terms.Count - 1 && terms.Skip(terms.IndexOf(all) + 1).Any(t => !t.IsModifier))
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

            foreach (var term in terms.Where(t => !t.IsModifier && t.Name == "include" && !string.IsNullOrEmpty(t.Argument)))
            {
                state.Includes++;
                await FollowAsync(domain, term.Argument!, "include:", depth, state, cancellationToken).ConfigureAwait(false);
            }

            if (all is not null)
            {
                return all.Qualifier;
            }

            if (redirect?.Argument is { } target)
            {
                return await FollowAsync(domain, target, "redirect=", depth, state, cancellationToken).ConfigureAwait(false);
            }

            return null;
        }
        finally
        {
            state.Visited.Remove(domain);
        }
    }

    /// <summary>
    /// Follows an <c>include:</c> or <c>redirect=</c> to the target's SPF record and evaluates it, unless it is a
    /// macro, a loop, too deep or beyond twice the lookup limit.
    /// </summary>
    /// <returns>The target's effective <c>all</c> qualifier, or null when it has none or was not followed.</returns>
    private async Task<char?> FollowAsync(string parent, string target, string via, int depth, EvaluationState state, CancellationToken cancellationToken)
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
            state.Findings.Add(new Finding(Severity.Error, FindingCode.SpfIncludeMissing,
                records.Count == 0 ? $"{via}{name} has no SPF record" : $"{via}{name} has {records.Count} SPF records",
                $"{parent} refers to {name}, but {(records.Count == 0 ? (response.Status == DnsResponseStatus.NameError ? "that name doesn't exist" : "it has no SPF record") : "it has more than one SPF record")}. " +
                "Receivers stop with permerror and SPF fails. Check the provider's documentation for the correct include, or remove it."));
            return null;
        }

        return await EvaluateAsync(name, records[0], via, depth + 1, state, cancellationToken).ConfigureAwait(false);
    }
}
