using System.Globalization;
using CertCheck.Core.Analysis;
using CertCheck.Core.Certificates;
using CertCheck.Core.Dns;
using CertCheck.Core.Interop;

namespace CertCheck.Core.Email;

/// <summary>A DKIM public key decoded from a <c>p=</c> tag.</summary>
/// <param name="Algorithm">The key algorithm: <c>RSA</c> or <c>Ed25519</c>.</param>
/// <param name="Bits">The key size in bits.</param>
/// <param name="BareRsaPublicKey">True when an RSA key was published as a bare RSAPublicKey instead of a
/// SubjectPublicKeyInfo.</param>
public sealed record DkimKey(string Algorithm, int Bits, bool BareRsaPublicKey = false);

/// <summary>
/// Checks a domain's DKIM keys (RFC 6376): looks up <c>&lt;selector&gt;._domainkey.&lt;domain&gt;</c> for the given
/// selectors (or common ones), and checks each record's tags and public key, whose size OpenSSL measures.
/// </summary>
/// <param name="resolver">Resolves the DKIM key records.</param>
public sealed class DkimAnalyzer(IDnsResolver resolver)
{
    /// <summary>Gets the selectors of common mail services, tried when none are given (DNS cannot list them).</summary>
    public static IReadOnlyList<string> CommonSelectors { get; } =
    [
        "selector1", "selector2",          // Microsoft 365
        "google",                          // Google Workspace
        "default", "dkim", "mail", "email", "smtp", "selector", "key1",
        "k1", "k2", "k3",                  // Mailchimp, others
        "s1", "s2", "smtpapi",             // SendGrid
        "mandrill",                        // Mandrill
        "fm1", "fm2", "fm3",               // Fastmail
        "zmail",                           // Zoho
        "mxvault", "everlytickey1", "everlytickey2",
        "protonmail", "protonmail2", "protonmail3",
    ];

    /// <summary>
    /// Splits text such as <c>selector1, google s1</c> into distinct selectors; full names such as
    /// <c>s1._domainkey.example.com</c> are accepted too.
    /// </summary>
    /// <param name="text">The selectors, separated by commas, semicolons or white space.</param>
    /// <returns>The distinct selectors, lower-cased.</returns>
    public static IReadOnlyList<string> ParseSelectors(string? text) =>
        (text ?? string.Empty)
            .Split([',', ';', ' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Select(s =>
            {
                var index = s.IndexOf("._domainkey", StringComparison.OrdinalIgnoreCase);
                return (index > 0 ? s[..index] : s).Trim().TrimEnd('.').ToLowerInvariant();
            })
            .Where(s => s.Length > 0)
            .Distinct()
            .ToList();

    /// <summary>Looks up and checks the DKIM keys of a domain.</summary>
    /// <param name="domain">The mail domain.</param>
    /// <param name="selectors">The selectors to check; when empty, <see cref="CommonSelectors"/> are tried.</param>
    /// <param name="mailProvider">The mail service the MX records point to (see <see cref="MxAnalyzer.ProviderFor"/>),
    /// used for a hint when no key is found; null when unknown.</param>
    /// <param name="cancellationToken">Cancels the lookups.</param>
    /// <returns>The DKIM section of the report.</returns>
    public async Task<EmailCheckSection> AnalyzeAsync(string domain, IReadOnlyList<string> selectors, string? mailProvider, CancellationToken cancellationToken)
    {
        var specified = selectors.Count > 0;
        var toCheck = specified ? selectors : CommonSelectors;
        var section = new EmailCheckSection
        {
            Title = "DKIM",
            Purpose = "Public keys that verify the signatures on outgoing mail",
            QueriedName = specified
                ? string.Join(", ", toCheck.Select(s => $"{s}._domainkey.{domain}"))
                : $"<selector>._domainkey.{domain} for {toCheck.Count} common selectors",
            Summary = "Not checked",
            Findings = [],
        };

        using var gate = new SemaphoreSlim(8);
        var lookups = toCheck.Select(async selector =>
        {
            string name;
            try
            {
                name = DnsNames.Normalize($"{selector}._domainkey.{domain}");
            }
            catch (DnsInputException)
            {
                return (selector, Name: $"{selector}._domainkey.{domain}", Response: (DnsResponse?)null);
            }

            await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                return (selector, Name: name, Response: (DnsResponse?)await resolver.QueryAsync(name, DnsRecordType.TXT, cancellationToken).ConfigureAwait(false));
            }
            finally
            {
                gate.Release();
            }
        }).ToList();
        var results = await Task.WhenAll(lookups).ConfigureAwait(false);

        var findings = new List<Finding>();
        var records = new List<string>();
        var details = new List<ReportRow>();
        var found = 0;
        var usable = 0;
        var failed = new List<(string Selector, DnsResponse Response)>();
        foreach (var (selector, name, response) in results)
        {
            if (response is null)
            {
                findings.Add(new Finding(Severity.Error, FindingCode.DkimInvalid, $"\"{selector}\" is not a valid selector", "Selectors may contain letters, digits, hyphens and dots."));
                continue;
            }

            if (!response.Responded || response.Status is not (DnsResponseStatus.NoError or DnsResponseStatus.NameError))
            {
                if (specified)
                {
                    findings.Add(new Finding(Severity.Warning, FindingCode.EmailLookupFailed, $"Could not look up DKIM selector \"{selector}\"", response.Describe()));
                }
                else
                {
                    failed.Add((selector, response));
                }

                continue;
            }

            var keys = response.TxtStrings().Where(t => t.Contains("p=", StringComparison.Ordinal) || t.Contains("v=DKIM1", StringComparison.OrdinalIgnoreCase)).ToList();
            if (keys.Count == 0)
            {
                if (specified)
                {
                    findings.Add(new Finding(Severity.Error, FindingCode.DkimNotFound, $"No DKIM key for selector \"{selector}\"",
                        response.MissingAliasTarget is { } target
                            ? $"{name} is an alias (CNAME) for {target}, which doesn't exist. Mail signed with s={selector} fails DKIM. " +
                              "Check the CNAME's target for typos, and that the mail service has published its key (some do only once DKIM is turned on there)."
                            : $"{name} {(response.Status == DnsResponseStatus.NameError ? "doesn't exist" : "has no DKIM record")}. Mail signed with s={selector} fails " +
                              "DKIM. Check the selector in a message's DKIM-Signature header, and that the record was published in the right DNS zone."));
                }

                continue;
            }

            found++;
            var alias = response.AliasChain.Count > 0 ? $" → CNAME {string.Join(" → ", response.AliasChain.Select(c => c.Target))}" : string.Empty;
            records.AddRange(keys.Select(k => $"{selector}{alias}: {Shorten(k)}"));
            if (keys.Count > 1)
            {
                findings.Add(new Finding(Severity.Error, FindingCode.DkimInvalid, $"Selector \"{selector}\" has {keys.Count} DKIM records",
                    $"{name} must have exactly one DKIM key record; receivers may pick either one or fail."));
                continue;
            }

            var (finding, key, ignored) = Evaluate(selector, keys[0]);
            findings.AddRange(finding);
            if (key is not null && ignored is null)
            {
                usable++;
                details.Add(new ReportRow(selector, $"{key.Algorithm} {key.Bits.ToString(CultureInfo.InvariantCulture)}-bit{alias}"));
            }
            else if (key is not null)
            {
                details.Add(new ReportRow(selector, $"{key.Algorithm} {key.Bits.ToString(CultureInfo.InvariantCulture)}-bit{alias}, ignored by receivers ({ignored})"));
            }
            else
            {
                details.Add(new ReportRow(selector, finding.Any(f => f.Code == FindingCode.DkimRevoked) ? "Revoked (empty key)" : "Invalid"));
            }
        }

        if (failed.Count > 0)
        {
            // One finding for all of them; when no key was found, it may be one of these that has it.
            findings.Add(new Finding(found == 0 ? Severity.Warning : Severity.Info, FindingCode.EmailLookupFailed,
                failed.Count == toCheck.Count ? "Could not look up the common DKIM selectors" : $"Could not look up {failed.Count} of the {toCheck.Count} common DKIM selectors",
                $"{failed[0].Response.Describe()}. Whether these have a key isn't known: {EmailChecker.NameSome(failed.Select(f => f.Selector).ToList())}."));
        }

        if (found == 0 && !specified && failed.Count < toCheck.Count)
        {
            var hint = mailProvider switch
            {
                "Microsoft 365" => " Microsoft 365 publishes selector1 and selector2 as CNAME records once DKIM signing is turned on for the domain (Microsoft Defender portal → Email authentication settings → DKIM).",
                "Google Workspace" => " Google Workspace uses the selector \"google\" by default once DKIM is turned on in the Admin console (Apps → Google Workspace → Gmail → Authenticate email).",
                _ => string.Empty,
            };
            findings.Add(new Finding(Severity.Info, FindingCode.DkimNoneDiscovered, "No DKIM key found at the common selectors",
                $"DKIM selectors can't be listed from DNS, so only {toCheck.Count - failed.Count} common names were tried. Find the s= value in the DKIM-Signature " +
                $"header of a message sent from this domain and enter it as a selector.{hint}"));
        }

        return section with
        {
            Summary = found == 0 ? (specified ? "Not found" : failed.Count == toCheck.Count ? "Lookup failed" : "None found")
                : usable == 0 ? "No usable key"
                : usable == 1 ? "1 key" : $"{usable} keys",
            Records = records,
            Details = details,
            Findings = findings,
        };
    }

    /// <summary>Shortens a long <c>p=</c> value for display to its first 32 characters and its length.</summary>
    private static string Shorten(string record)
    {
        var index = record.IndexOf("p=", StringComparison.Ordinal);
        if (index < 0)
        {
            return record;
        }

        var end = record.IndexOf(';', index);
        var key = (end < 0 ? record[(index + 2)..] : record[(index + 2)..end]).Trim();
        return key.Length <= 40
            ? record
            : record[..(index + 2)] + key[..32] + $"…({key.Length} chars)" + (end < 0 ? string.Empty : record[end..]);
    }

    /// <summary>Checks the tags and the public key of one DKIM key record.</summary>
    /// <returns>
    /// The findings, the key (null when there is none or it cannot be read) and, when receivers ignore the key, why.
    /// </returns>
    private static (List<Finding> Findings, DkimKey? Key, string? Ignored) Evaluate(string selector, string record)
    {
        var findings = new List<Finding>();
        string? ignored = null;
        var (tags, invalid) = TagList.Parse(record);
        foreach (var part in invalid)
        {
            findings.Add(new Finding(Severity.Warning, FindingCode.DkimInvalid, $"{selector}: invalid part \"{Truncate(part)}\"", "DKIM records are tag=value pairs separated by semicolons."));
        }

        if (tags.GroupBy(t => t.Key).FirstOrDefault(g => g.Count() > 1) is { } repeated)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.DkimInvalid, $"{selector}: {repeated.Key}= appears more than once",
                "A tag may appear only once; with a repeated one, the whole record is invalid (RFC 6376 §3.2). Remove the extra one."));
            ignored = $"{repeated.Key}= repeated";
        }

        var version = tags.Get("v");
        if (version is not null && (version != "DKIM1" || tags[0].Key != "v"))
        {
            findings.Add(new Finding(Severity.Error, FindingCode.DkimInvalid, $"{selector}: v= must be \"DKIM1\" and come first",
                "Receivers ignore a key record whose version tag is wrong or not first."));
            ignored ??= version != "DKIM1" ? $"v={version}" : "v= not first";
        }

        var flags = (tags.Get("t") ?? string.Empty).Split(':', StringSplitOptions.TrimEntries);
        if (flags.Contains("y", StringComparer.OrdinalIgnoreCase))
        {
            findings.Add(new Finding(Severity.Warning, FindingCode.DkimTestMode, $"{selector}: testing mode (t=y)",
                "Receivers treat signatures made with this key as if the message were unsigned. Remove t=y once DKIM signing works."));
        }

        var services = tags.Get("s");
        if (services is not null && !services.Split(':', StringSplitOptions.TrimEntries).Any(s => s is "*" or "email"))
        {
            findings.Add(new Finding(Severity.Error, FindingCode.DkimInvalid, $"{selector}: not for email (s={services})",
                "Receivers ignore this key for email (RFC 6376 §3.6.1), so mail signed with it fails DKIM. Use s=email or leave s= out."));
            ignored ??= $"s={services}";
        }

        var hashes = tags.Get("h");
        if (hashes is not null && !hashes.Split(':', StringSplitOptions.TrimEntries).Contains("sha256", StringComparer.OrdinalIgnoreCase))
        {
            findings.Add(new Finding(Severity.Error, FindingCode.DkimWeakKey, $"{selector}: SHA-256 not allowed (h={hashes})",
                "No signature can pass with this key: receivers accept only the hashes h= lists, and RFC 8301 forbids SHA-1. Allow sha256 (or remove h=)."));
            ignored ??= $"h={hashes}";
        }

        var p = tags.Get("p");
        if (p is null)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.DkimInvalid, $"{selector}: no public key (p=)", "The p= tag with the public key is required."));
            return (findings, null, null);
        }

        if (p.Length == 0)
        {
            findings.Add(new Finding(Severity.Info, FindingCode.DkimRevoked, $"{selector}: key revoked (empty p=)",
                "An empty key means this selector was retired; signatures using it fail. That's normal after a key rotation if another selector is in use."));
            return (findings, null, null);
        }

        var keyType = (tags.Get("k") ?? "rsa").ToLowerInvariant();
        byte[] der;
        try
        {
            der = Convert.FromBase64String(string.Concat(p.Where(c => !char.IsWhiteSpace(c))));
        }
        catch (FormatException)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.DkimInvalid, $"{selector}: the key is not valid base64",
                "p= is damaged (often by a line break, quote or space added when the record was pasted into DNS)."));
            return (findings, null, null);
        }

        var key = DecodeKey(keyType, der);
        if (key is null)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.DkimInvalid, $"{selector}: the {keyType.ToUpperInvariant()} key can't be read",
                keyType is "rsa" or "ed25519"
                    ? "p= doesn't contain a valid public key. It may have been truncated when it was added to DNS (long keys must be split into 255-character strings)."
                    : $"k={keyType} is not a DKIM key type (use rsa or ed25519)."));
            return (findings, null, null);
        }

        if (key.Algorithm == "RSA")
        {
            if (key.Bits < 1024)
            {
                ignored ??= "smaller than 1024 bits";
            }

            var size = key.Bits switch
            {
                < 1024 => new Finding(Severity.Error, FindingCode.DkimWeakKey, $"{selector}: RSA key is only {key.Bits} bits",
                    "Receivers must ignore signatures made with keys smaller than 1024 bits (RFC 8301). Generate a 2048-bit key."),
                < 2048 => new Finding(Severity.Warning, FindingCode.DkimWeakKey, $"{selector}: RSA key is {key.Bits} bits",
                    "1024-bit keys are accepted but considered weak. Rotate to a 2048-bit key."),
                _ => new Finding(Severity.Ok, FindingCode.DkimKeyValid, $"{selector}: RSA {key.Bits}-bit key", "The public key is valid."),
            };

            // A key that receivers ignore is not reported as valid, however good the key itself is.
            if (size.Severity > Severity.Ok || ignored is null)
            {
                findings.Add(size);
            }

            if (key.BareRsaPublicKey)
            {
                findings.Add(new Finding(Severity.Info, FindingCode.DkimInvalid, $"{selector}: key published as a bare RSAPublicKey",
                    "Most receivers accept it, but the standard format is SubjectPublicKeyInfo (base64 starting with \"MII\")."));
            }
        }
        else if (ignored is null)
        {
            findings.Add(new Finding(Severity.Ok, FindingCode.DkimKeyValid, $"{selector}: Ed25519 key",
                "Valid (RFC 8463). Not every receiver verifies Ed25519 yet, so also sign with an RSA key."));
        }

        return (findings, key, ignored);
    }

    /// <summary>Truncates text to 40 characters for a finding title.</summary>
    private static string Truncate(string text) => text.Length > 40 ? text[..40] + "…" : text;

    /// <summary>
    /// Decodes a DKIM public key with OpenSSL. An RSA key is read as a SubjectPublicKeyInfo, or failing that as a bare
    /// RSAPublicKey; an Ed25519 key is the raw 32-byte key (RFC 8463).
    /// </summary>
    /// <param name="keyType">The <c>k=</c> value, lower-cased: <c>rsa</c> or <c>ed25519</c>.</param>
    /// <param name="der">The decoded <c>p=</c> value.</param>
    /// <returns>The key, or null when it is not a valid key of that type.</returns>
    public static unsafe DkimKey? DecodeKey(string keyType, byte[] der)
    {
        if (keyType == "ed25519")
        {
            // RFC 8463: the raw 32-byte public key, not SubjectPublicKeyInfo.
            return der.Length == 32 ? new DkimKey("Ed25519", 256) : null;
        }

        if (keyType != "rsa" || der.Length == 0)
        {
            return null;
        }

        OpenSsl.EnsureAvailable();
        try
        {
            fixed (byte* data = der)
            {
                var cursor = data;
                using (var spki = LibCrypto.d2i_PUBKEY(0, &cursor, new CLong(der.Length)))
                {
                    if (!spki.IsInvalid && cursor == data + der.Length)
                    {
                        var details = KeyInspector.Describe(spki);
                        return details.Algorithm.StartsWith("RSA", StringComparison.OrdinalIgnoreCase) ? new DkimKey("RSA", details.Bits) : null;
                    }
                }

                LibCrypto.ERR_clear_error();
                cursor = data;
                using var bare = LibCrypto.d2i_PublicKey(6 /* EVP_PKEY_RSA */, 0, &cursor, new CLong(der.Length));
                return !bare.IsInvalid && cursor == data + der.Length ? new DkimKey("RSA", KeyInspector.Describe(bare).Bits, BareRsaPublicKey: true) : null;
            }
        }
        finally
        {
            LibCrypto.ERR_clear_error();
        }
    }
}
