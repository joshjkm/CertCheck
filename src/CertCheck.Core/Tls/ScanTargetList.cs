namespace CertCheck.Core.Tls;

/// <summary>One line of a Scan List: the text as typed, and the parser's message when it doesn't parse.</summary>
/// <param name="Text">The line as typed, trimmed.</param>
/// <param name="Error">The parser's message when the line is not a valid target, or null.</param>
public sealed record ScanTarget(string Text, string? Error);

/// <summary>Turns the Scan List text (one target per line) into the targets to scan.</summary>
public static class ScanTargetList
{
    /// <summary>Splits on any line ending, trims each line and drops empty ones. Comment lines are kept.</summary>
    /// <param name="text">The Scan List text; null is treated as empty.</param>
    /// <returns>The non-empty lines, in order.</returns>
    public static IReadOnlyList<string> Lines(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return [];
        }

        return text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    /// <summary>
    /// Returns the scannable lines: comments (starting with <c>#</c>) are skipped, each line is parsed with
    /// <see cref="TlsScanner.ParseTarget"/>, and a later line for an already-seen host and port is dropped.
    /// </summary>
    /// <param name="text">The Scan List text; null is treated as empty.</param>
    /// <returns>
    /// The targets in order; a line that doesn't parse is kept with its error (once per distinct text, ignoring case).
    /// </returns>
    public static IReadOnlyList<ScanTarget> Parse(string? text)
    {
        var targets = new List<ScanTarget>();
        var seen = new HashSet<(string Host, int Port)>();

        foreach (var line in Lines(text))
        {
            if (line.StartsWith('#'))
            {
                continue;
            }

            try
            {
                var (host, port) = TlsScanner.ParseTarget(line);
                if (seen.Add((host.ToLowerInvariant(), port)))
                {
                    targets.Add(new ScanTarget(line, null));
                }
            }
            catch (TlsScanException ex)
            {
                if (seen.Add((line.ToLowerInvariant(), -1)))
                {
                    targets.Add(new ScanTarget(line, ex.Message));
                }
            }
        }

        return targets;
    }
}
