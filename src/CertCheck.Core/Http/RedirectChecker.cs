using System.Globalization;
using System.Net;
using System.Text;
using CertCheck.Core.Analysis;
using CertCheck.Core.Dns;

namespace CertCheck.Core.Http;

/// <summary>Input for the redirect check.</summary>
public sealed record RedirectCheckRequest
{
    /// <summary>
    /// Gets the URL to request, e.g. "http://example.com/old-page" (http:// is assumed when no scheme is given).
    /// </summary>
    public required string Url { get; init; }

    /// <summary>
    /// Gets the IP address or host name to connect to for the URL's host instead of its DNS records, e.g. a new server
    /// before DNS is changed. Applies to every request for that host (http and https); other hosts in the chain are
    /// resolved normally.
    /// </summary>
    public string? ConnectTo { get; init; }

    /// <summary>
    /// Gets where the chain should end, e.g. "https://www.example.com/new-page". Without a scheme, only the host, path
    /// and query are compared.
    /// </summary>
    public string? ExpectedUrl { get; init; }

    /// <summary>Gets the most redirects followed before the chain is reported as too long (default 10).</summary>
    public int MaxRedirects { get; init; } = 10;

    /// <summary>
    /// Gets the time limit for each request's connection and each send and receive (default 10 seconds).
    /// </summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Gets the time at which certificates are evaluated (defaults to now).</summary>
    public DateTimeOffset? Now { get; init; }
}

/// <summary>One request in a redirect chain.</summary>
public sealed record RedirectHop
{
    /// <summary>Gets the request's position in the chain, from 1.</summary>
    public required int Number { get; init; }
    /// <summary>Gets the URL requested.</summary>
    public required Uri Url { get; init; }

    /// <summary>
    /// Gets the address that was connected to (null when the connection failed before one was chosen).
    /// </summary>
    public IPAddress? RemoteAddress { get; init; }

    /// <summary>Gets a value indicating whether the "connect to" override was used instead of DNS.</summary>
    public bool UsedConnectTo { get; init; }

    /// <summary>Gets the response, or null when the request failed.</summary>
    public HttpProbeResult? Response { get; init; }

    /// <summary>Gets the TLS details (also set when the handshake worked but the HTTP request then failed).</summary>
    public HttpTlsInfo? Tls { get; init; }

    /// <summary>Gets why the request failed, when it did.</summary>
    public string? Error { get; init; }

    /// <summary>Gets the Location header exactly as sent, when the response is a redirect.</summary>
    public string? Location => Response?.IsRedirect == true ? Response.Header("Location") : null;

    /// <summary>
    /// Gets the absolute URL the redirect points to (null when the response is not a redirect or has no usable
    /// Location).
    /// </summary>
    public Uri? NextUrl { get; init; }

    /// <summary>Gets the findings about this request: its certificate, its redirect, or why it failed.</summary>
    public required IReadOnlyList<Finding> Findings { get; init; }

    /// <summary>Gets the highest severity among the request's findings (Ok when there are none).</summary>
    public Severity Severity => Findings.Select(f => f.Severity).DefaultIfEmpty(Severity.Ok).Max();
}

/// <summary>The result of a redirect check: each request in the chain and the findings about it.</summary>
public sealed record RedirectCheckResult
{
    /// <summary>Gets the URL the chain started from.</summary>
    public required Uri RequestedUrl { get; init; }
    /// <summary>Gets the requests made, in order.</summary>
    public required IReadOnlyList<RedirectHop> Hops { get; init; }

    /// <summary>
    /// Gets where the chain ended: the last URL requested, or for a loop or too many redirects, the URL the last
    /// redirect pointed to, which was not requested.
    /// </summary>
    public required Uri FinalUrl { get; init; }

    /// <summary>Gets the status of the last response (null when the last request failed).</summary>
    public int? FinalStatus { get; init; }

    /// <summary>Gets the expected final URL as entered, or null when none was given.</summary>
    public string? ExpectedUrl { get; init; }

    /// <summary>
    /// Gets the addresses used instead of DNS for the requested host (empty when no override was given).
    /// </summary>
    public IReadOnlyList<IPAddress> ConnectToAddresses { get; init; } = [];

    /// <summary>Gets the "connect to" override as entered, or null when none was given.</summary>
    public string? ConnectTo { get; init; }

    /// <summary>Gets the findings about the chain as a whole.</summary>
    public required IReadOnlyList<Finding> Findings { get; init; }

    /// <summary>Gets the number of redirects followed.</summary>
    public int RedirectCount => Hops.Count(h => h.NextUrl is not null);

    /// <summary>Gets the chain-level findings, then the findings of each request.</summary>
    public IEnumerable<Finding> AllFindings => Findings.Concat(Hops.SelectMany(h => h.Findings));
}

/// <summary>
/// Thrown when the redirect check can't start: the URL or the "connect to" override is not valid or can't be resolved.
/// </summary>
/// <param name="message">The message to show the user.</param>
public sealed class RedirectCheckException(string message) : Exception(message);

/// <summary>
/// Follows a URL's redirects one request at a time and checks each step: 3xx status with a Location header, HTTPS with
/// a valid certificate (OpenSSL chain and host name checks), no downgrade back to HTTP, loops, and where the chain
/// ends.
/// </summary>
/// <param name="resolver">The resolver for the host names in the chain.</param>
/// <param name="trustStore">The roots used to anchor the HTTPS servers' certificate chains.</param>
public sealed class RedirectChecker(IDnsResolver resolver, ITrustStore trustStore)
{
    /// <summary>Parses the URL to test, adding a scheme when none is given.</summary>
    /// <param name="text">The URL as typed.</param>
    /// <param name="defaultScheme">The scheme to add when the text has none.</param>
    /// <returns>The absolute http or https URL.</returns>
    /// <exception cref="RedirectCheckException">The text is empty or not a valid http or https URL.</exception>
    public static Uri ParseUrl(string? text, string defaultScheme = "http")
    {
        var value = (text ?? string.Empty).Trim();
        if (value.Length == 0)
        {
            throw new RedirectCheckException("Enter the URL to test, e.g. http://example.com/old-page.");
        }

        if (!UrlText.HasScheme(value))
        {
            value = defaultScheme + "://" + value;
        }

        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host))
        {
            throw new RedirectCheckException($"'{text}' is not a valid URL.");
        }

        return uri.Scheme is "http" or "https"
            ? uri
            : throw new RedirectCheckException($"'{text}' must be an http:// or https:// URL.");
    }

    /// <summary>
    /// Follows the redirects of the requested URL, one request at a time, and checks each request and the chain as a
    /// whole. The chain stops at a response that is not a usable redirect, a failed request, a loop, or when there are
    /// more than
    /// <see cref="RedirectCheckRequest.MaxRedirects"/> redirects.
    /// </summary>
    /// <param name="request">The URL, optional "connect to" override, expected URL and limits.</param>
    /// <param name="cancellationToken">Cancels the check.</param>
    /// <returns>The requests made and the findings.</returns>
    /// <exception cref="RedirectCheckException">
    /// The URL or the "connect to" override is not valid or can't be resolved.
    /// </exception>
    public async Task<RedirectCheckResult> CheckAsync(RedirectCheckRequest request, CancellationToken cancellationToken = default)
    {
        var start = ParseUrl(request.Url);
        var originalHost = HttpProbe.HostOf(start);
        var connectTo = await ResolveConnectToAsync(request.ConnectTo, cancellationToken).ConfigureAwait(false);
        var probe = new HttpProbe(resolver, trustStore);

        var hops = new List<RedirectHop>();
        var findings = new List<Finding>();
        var visited = new HashSet<string>(StringComparer.Ordinal);
        var url = start;
        var loop = false;
        var tooMany = false;

        while (true)
        {
            if (!visited.Add(url.AbsoluteUri))
            {
                loop = true;
                break;
            }

            if (hops.Count > request.MaxRedirects)
            {
                tooMany = true;
                break;
            }

            var useOverride = connectTo.Count > 0 && string.Equals(HttpProbe.HostOf(url), originalHost, StringComparison.OrdinalIgnoreCase);
            var hop = await RequestAsync(probe, hops.Count + 1, url, useOverride ? connectTo : null, request, cancellationToken).ConfigureAwait(false);
            hops.Add(hop);
            if (hop.NextUrl is null)
            {
                break;
            }

            url = hop.NextUrl;
        }

        findings.AddRange(EvaluateChain(start, hops, request, loop, tooMany));
        if (connectTo.Count > 0)
        {
            findings.Add(new Finding(Severity.Info, FindingCode.RedirectConnectTo, $"DNS bypassed for {originalHost}",
                $"Requests for {originalHost} were sent to {string.Join(", ", connectTo)} ({request.ConnectTo!.Trim()}) instead of the address in DNS. " +
                "Other host names in the chain were resolved normally."));
        }

        var last = hops[^1];
        return new RedirectCheckResult
        {
            RequestedUrl = start,
            Hops = hops,
            FinalUrl = loop || tooMany ? url : last.Url,
            FinalStatus = last.Response?.StatusCode,
            ExpectedUrl = string.IsNullOrWhiteSpace(request.ExpectedUrl) ? null : request.ExpectedUrl.Trim(),
            ConnectTo = string.IsNullOrWhiteSpace(request.ConnectTo) ? null : request.ConnectTo.Trim(),
            ConnectToAddresses = connectTo,
            Findings = findings,
        };
    }

    /// <summary>
    /// Resolves the "connect to" override to the addresses to use (empty when none is given); a port or path is
    /// refused.
    /// </summary>
    private async Task<IReadOnlyList<IPAddress>> ResolveConnectToAsync(string? connectTo, CancellationToken cancellationToken)
    {
        var text = (connectTo ?? string.Empty).Trim();
        if (text.Length == 0)
        {
            return [];
        }

        if (DnsServerAddress.TryParseAddress(text.Trim('[', ']'), out var address))
        {
            return [address];
        }

        if (text.Contains(':') || text.Contains('/'))
        {
            throw new RedirectCheckException($"'{text}': enter only an IP address or host name to connect to. The port comes from the URL.");
        }

        try
        {
            DnsNames.Normalize(text);
        }
        catch (DnsInputException)
        {
            throw new RedirectCheckException($"'{text}' is not a valid IP address or host name.");
        }

        try
        {
            return await resolver.ResolveHostAsync(text, cancellationToken).ConfigureAwait(false);
        }
        catch (HostResolutionException ex)
        {
            throw new RedirectCheckException($"Could not resolve the server to connect to, {ex.Host}: {ex.Reason}.");
        }
    }

    /// <summary>
    /// Sends one request of the chain and checks its certificate and its redirect; a failed request becomes a hop with
    /// an error instead of an exception.
    /// </summary>
    private static async Task<RedirectHop> RequestAsync(HttpProbe probe, int number, Uri url, IReadOnlyList<IPAddress>? addresses,
        RedirectCheckRequest request, CancellationToken cancellationToken)
    {
        var findings = new List<Finding>();
        var host = HttpProbe.HostOf(url);
        HttpProbeResult response;
        try
        {
            response = await probe.SendAsync(new HttpProbeRequest { Url = url, Addresses = addresses, Timeout = request.Timeout, Now = request.Now },
                cancellationToken).ConfigureAwait(false);
        }
        catch (HttpProbeException ex)
        {
            findings.AddRange(CertificateFindings(ex.Tls, host));
            findings.Add(new Finding(Severity.Error, FindingCode.HttpRequestFailed, $"Request {number} failed: {url}", ex.Message));
            return new RedirectHop
            {
                Number = number,
                Url = url,
                RemoteAddress = ex.RemoteAddress,
                UsedConnectTo = addresses is not null,
                Tls = ex.Tls,
                Error = ex.Message,
                Findings = findings,
            };
        }

        findings.AddRange(CertificateFindings(response.Tls, host));
        Uri? next = null;
        if (response.IsRedirect)
        {
            var location = response.Header("Location");
            if (string.IsNullOrWhiteSpace(location))
            {
                findings.Add(new Finding(Severity.Error, FindingCode.RedirectNoLocation, $"{response.StatusCode} without a Location header",
                    $"{url} answered {response.StatusCode} {response.ReasonPhrase} but didn't say where to go. Browsers show an error or an empty page."));
            }
            else if (!Uri.TryCreate(url, location.Trim(), out next) || next.Scheme is not ("http" or "https") || string.IsNullOrEmpty(next.Host))
            {
                findings.Add(new Finding(Severity.Error, FindingCode.RedirectBadLocation, "Location header is not a valid web address",
                    $"{url} redirects to \"{location}\", which is not an http:// or https:// URL."));
                next = null;
            }
        }

        return new RedirectHop
        {
            Number = number,
            Url = url,
            RemoteAddress = response.RemoteAddress,
            UsedConnectTo = addresses is not null,
            Response = response,
            Tls = response.Tls,
            NextUrl = next,
            Findings = findings,
        };
    }

    /// <summary>
    /// Returns the warnings and errors about an HTTPS server's certificate, followed by one OK finding when none of
    /// them is an error; nothing for HTTP.
    /// </summary>
    private static IEnumerable<Finding> CertificateFindings(HttpTlsInfo? tls, string host)
    {
        if (tls?.Analysis is not { } analysis)
        {
            yield break;
        }

        var problems = analysis.Findings.Where(f => f.Severity >= Severity.Warning).ToList();
        foreach (var problem in problems)
        {
            yield return problem with { Title = $"{problem.Title} ({host})" };
        }

        if (problems.All(p => p.Severity < Severity.Error) && analysis.EndEntity is { } leaf)
        {
            yield return new Finding(Severity.Ok, FindingCode.HttpsCertificateValid, $"Certificate valid for {host}",
                $"{leaf.DisplayName}, issued by {leaf.IssuerDisplayName}, valid until {leaf.NotAfter.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}. " +
                (analysis.IsTrusted ? "The chain is trusted and complete" : "The chain's root is not trusted on this computer (see the warning)") +
                $" ({tls.Protocol}).", leaf.Sha256Fingerprint);
        }
    }

    /// <summary>
    /// Judges the final page's HSTS header by its max-age, the only required directive (RFC 6797, section 6.1): zero
    /// turns HSTS off, and browsers ignore a header whose max-age is missing, repeated or not a number.
    /// </summary>
    private static Finding HstsFinding(string? header)
    {
        if (header is null)
        {
            return new Finding(Severity.Info, FindingCode.HstsMissing, "No HSTS header on the final page",
                "Strict-Transport-Security tells browsers to always use HTTPS for this host, so they skip the HTTP redirect next time. " +
                "Consider adding \"Strict-Transport-Security: max-age=31536000\".");
        }

        var maxAges = header.Split(';')
            .Select(directive => directive.Split('=', 2, StringSplitOptions.TrimEntries))
            .Where(parts => string.Equals(parts[0], "max-age", StringComparison.OrdinalIgnoreCase))
            .Select(parts => parts.Length > 1 ? parts[1] : string.Empty)
            .Select(value => value.Length >= 2 && value.StartsWith('"') && value.EndsWith('"') ? value[1..^1] : value)
            .ToList();
        if (maxAges.Count != 1 || maxAges[0].Length == 0 || !maxAges[0].All(char.IsAsciiDigit))
        {
            return new Finding(Severity.Warning, FindingCode.HstsInvalid, "HSTS header is not valid",
                $"Strict-Transport-Security: {header}\nBrowsers ignore this header: it needs exactly one max-age with a whole number of seconds, e.g. \"max-age=31536000\".");
        }

        return maxAges[0].All(digit => digit == '0')
            ? new Finding(Severity.Info, FindingCode.HstsDisabled, "HSTS is turned off (max-age=0)",
                $"Strict-Transport-Security: {header}\nA max-age of 0 tells browsers to forget that this host uses HSTS. To turn it on, use e.g. \"max-age=31536000\".")
            : new Finding(Severity.Ok, FindingCode.HstsEnabled, "HSTS is enabled", $"Strict-Transport-Security: {header}");
    }

    /// <summary>
    /// Builds the findings about the chain as a whole: loops, too many redirects, no redirect, permanent or temporary
    /// redirects, HTTPS to HTTP downgrades, long chains, the final page and its HSTS header, and the expected URL.
    /// </summary>
    private static List<Finding> EvaluateChain(Uri start, List<RedirectHop> hops, RedirectCheckRequest request, bool loop, bool tooMany)
    {
        var findings = new List<Finding>();
        var redirects = hops.Where(h => h.NextUrl is not null).ToList();
        var last = hops[^1];

        if (loop)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.RedirectLoop, "Redirect loop",
                $"The chain comes back to {last.NextUrl}, so browsers stop with \"too many redirects\". Check the rules that send requests back and forth (often HTTP ↔ HTTPS or with ↔ without www)."));
        }
        else if (tooMany)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.RedirectTooMany, $"More than {request.MaxRedirects} redirects",
                "Browsers give up after about 20 redirects; the chain should take one or two."));
        }

        var first = hops[0];
        if (first.Response is { } firstResponse && !firstResponse.IsRedirect)
        {
            findings.Add(new Finding(Severity.Warning, FindingCode.RedirectMissing, $"No redirect: {start} answered {firstResponse.StatusCode} {firstResponse.ReasonPhrase}".TrimEnd(),
                "The server answered the request itself instead of redirecting (a 301, 302, 307 or 308 status with a Location header)."));
        }

        foreach (var hop in redirects)
        {
            var response = hop.Response!;
            findings.Add(response.StatusCode is 301 or 308
                ? new Finding(Severity.Ok, FindingCode.RedirectPermanent, $"Permanent redirect ({response.StatusCode} {response.ReasonPhrase}): {hop.Url} → {hop.NextUrl}",
                    "Browsers and search engines remember a permanent redirect and move links and ranking to the new address." +
                    (response.StatusCode == 301 ? " (Browsers may change a POST to GET on a 301; 308 keeps the method.)" : string.Empty))
                : new Finding(Severity.Info, FindingCode.RedirectTemporary, $"Temporary redirect ({response.StatusCode} {response.ReasonPhrase}): {hop.Url} → {hop.NextUrl}",
                    "Browsers and search engines keep using the old address and don't move ranking to the new one. Use 301 or 308 if the move is permanent."));

            if (hop.Url.Scheme == "https" && hop.NextUrl!.Scheme == "http")
            {
                findings.Add(new Finding(Severity.Error, FindingCode.RedirectDowngrade, $"Redirect from HTTPS to HTTP (request {hop.Number})",
                    $"{hop.Url} sends visitors to the unencrypted {hop.NextUrl}. Browsers warn about this, and HSTS will block it."));
            }
        }

        if (redirects.Count > 3)
        {
            findings.Add(new Finding(Severity.Info, FindingCode.RedirectLongChain, $"{redirects.Count} redirects before the final page",
                "Each redirect costs the visitor a round trip (and a new connection when the host changes). Point the first redirect straight at the final URL."));
        }

        if (!loop && !tooMany && last.Response is { } final)
        {
            if (start.Scheme == "http" && final.Url.Scheme == "https" && redirects.Count > 0)
            {
                findings.Add(new Finding(Severity.Ok, FindingCode.RedirectToHttps, "HTTP is redirected to HTTPS",
                    $"Visitors who type or follow {start} end up on an encrypted connection."));
            }
            else if (final.Url.Scheme == "http")
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.RedirectInsecureDestination, "The final page is not HTTPS",
                    $"{final.Url} is served without encryption. Browsers mark it \"Not secure\"."));
            }

            if (!final.IsRedirect)
            {
                findings.Add(final.StatusCode switch
                {
                    >= 200 and < 300 => new Finding(Severity.Ok, FindingCode.RedirectDestinationOk, $"Final page answers {final.StatusCode} {final.ReasonPhrase}".TrimEnd(),
                        $"{final.Url} loads successfully."),
                    >= 400 => new Finding(Severity.Error, FindingCode.RedirectDestinationError, $"Final page answers {final.StatusCode} {final.ReasonPhrase}".TrimEnd(),
                        $"The redirect works, but {final.Url} returns an error page."),
                    _ => new Finding(Severity.Warning, FindingCode.RedirectDestinationError, $"Final page answers {final.StatusCode} {final.ReasonPhrase}".TrimEnd(),
                        $"{final.Url} answered with a status that browsers don't treat as a page or a redirect."),
                });
            }

            if (final.Url.Scheme == "https" && final.StatusCode is >= 200 and < 300)
            {
                findings.Add(HstsFinding(final.Header("Strict-Transport-Security")));
            }
        }

        if (!string.IsNullOrWhiteSpace(request.ExpectedUrl))
        {
            findings.Add(CompareExpected(request.ExpectedUrl.Trim(), last, loop || tooMany));
        }

        return findings;
    }

    /// <summary>
    /// Compares where the chain ended with the expected URL. Without a scheme in the expected URL, the scheme and port
    /// are not compared.
    /// </summary>
    private static Finding CompareExpected(string expectedText, RedirectHop last, bool incomplete)
    {
        var hasScheme = UrlText.HasScheme(expectedText);
        Uri expected;
        try
        {
            expected = ParseUrl(expectedText, "https");
        }
        catch (RedirectCheckException ex)
        {
            return new Finding(Severity.Error, FindingCode.RedirectExpectedMismatch, "Expected URL is not valid", ex.Message);
        }

        if (incomplete || last.Response is null)
        {
            return new Finding(Severity.Error, FindingCode.RedirectExpectedMismatch, "Did not reach the expected URL",
                $"The chain stopped before reaching a final page; expected {expected}.");
        }

        var actual = last.Url;
        return SameUrl(expected, actual, compareScheme: hasScheme)
            ? new Finding(Severity.Ok, FindingCode.RedirectExpectedMatch, "Ends at the expected URL", $"{actual}")
            : new Finding(Severity.Error, FindingCode.RedirectExpectedMismatch, "Ends at a different URL than expected",
                $"Expected {(hasScheme ? expected.ToString() : expected.Host + expected.PathAndQuery)}\nActual   {actual}");
    }

    /// <summary>
    /// Compares two URLs: the scheme and port (optionally), host, path and query. The fragment is ignored and an empty
    /// path equals "/".
    /// </summary>
    /// <param name="expected">The expected URL.</param>
    /// <param name="actual">The actual URL.</param>
    /// <param name="compareScheme">Whether the scheme and port are compared.</param>
    /// <returns>True when the URLs match.</returns>
    public static bool SameUrl(Uri expected, Uri actual, bool compareScheme = true) =>
        (!compareScheme || string.Equals(expected.Scheme, actual.Scheme, StringComparison.OrdinalIgnoreCase)) &&
        string.Equals(HttpProbe.HostOf(expected), HttpProbe.HostOf(actual), StringComparison.OrdinalIgnoreCase) &&
        (!compareScheme || expected.Port == actual.Port) &&
        string.Equals(PathOf(expected), PathOf(actual), StringComparison.Ordinal) &&
        string.Equals(expected.Query, actual.Query, StringComparison.Ordinal);

    /// <summary>Returns the path of a URL, with "/" for an empty path.</summary>
    private static string PathOf(Uri uri) => string.IsNullOrEmpty(uri.AbsolutePath) ? "/" : uri.AbsolutePath;

    /// <summary>Formats the result as plain text, for tickets and e-mail.</summary>
    /// <param name="result">The redirect check result.</param>
    /// <returns>The text: the requests in order, then the findings, most severe first.</returns>
    public static string ToText(RedirectCheckResult result)
    {
        var text = new StringBuilder();
        text.AppendLine(CultureInfo.InvariantCulture, $"CertCheck redirect check: {result.RequestedUrl}");
        if (result.ConnectTo is not null)
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"Connect to: {result.ConnectTo} ({string.Join(", ", result.ConnectToAddresses)}) for {HttpProbe.HostOf(result.RequestedUrl)}");
        }

        if (result.ExpectedUrl is not null)
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"Expected:   {result.ExpectedUrl}");
        }

        text.AppendLine();
        foreach (var hop in result.Hops)
        {
            var address = hop.RemoteAddress is null ? string.Empty : $" [{hop.RemoteAddress}{(hop.UsedConnectTo ? ", DNS bypassed" : string.Empty)}]";
            text.AppendLine(CultureInfo.InvariantCulture, $"{hop.Number}. GET {hop.Url}{address}");
            if (hop.Tls is { } tls)
            {
                var subject = tls.ServedCertificates.Count > 0 ? $" ({tls.ServedCertificates[0].DisplayName})" : string.Empty;
                text.AppendLine(CultureInfo.InvariantCulture, $"   TLS: {tls.Protocol} {tls.Cipher}; certificate {(tls.CertificateValid ? "valid" : "has problems")}{subject}");
            }

            if (hop.Response is { } response)
            {
                text.AppendLine(CultureInfo.InvariantCulture, $"   {response.HttpVersion} {response.StatusCode} {response.ReasonPhrase}");
                if (hop.Location is { } location)
                {
                    text.AppendLine(CultureInfo.InvariantCulture, $"   Location: {location}");
                }
            }
            else
            {
                text.AppendLine(CultureInfo.InvariantCulture, $"   Failed: {hop.Error}");
            }
        }

        text.AppendLine().AppendLine("Findings:");
        foreach (var finding in result.AllFindings.OrderByDescending(f => f.Severity))
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"  [{finding.Severity}] {finding.Title}");
        }

        return text.ToString();
    }
}
