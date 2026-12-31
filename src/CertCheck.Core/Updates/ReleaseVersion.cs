using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text.RegularExpressions;

namespace CertCheck.Core.Updates;

/// <summary>
/// The version of a CertCheck release, e.g. <c>1.2.3</c> or <c>1.3.0-rc.1</c>, ordered by Semantic Versioning's rules: a
/// pre-release comes before its release, and build metadata doesn't count.
/// </summary>
public sealed partial class ReleaseVersion : IComparable<ReleaseVersion>
{
    private readonly int[] _numbers;
    private readonly string[] _preRelease;

    private ReleaseVersion(string text, int[] numbers, string[] preRelease)
    {
        Text = text;
        _numbers = numbers;
        _preRelease = preRelease;
    }

    /// <summary>Gets the version as written, without a leading "v" and build metadata.</summary>
    public string Text { get; }

    /// <summary>Reads a version or a release tag.</summary>
    /// <param name="text">The version, with or without a leading "v", e.g. <c>v1.2.3</c>.</param>
    /// <param name="version">The version read, or null when <paramref name="text"/> isn't one.</param>
    /// <returns>true when <paramref name="text"/> is a version; otherwise, false.</returns>
    public static bool TryParse(string? text, [NotNullWhen(true)] out ReleaseVersion? version)
    {
        version = null;
        var match = Pattern().Match(text ?? string.Empty);
        if (!match.Success)
        {
            return false;
        }

        var parts = match.Groups["numbers"].Value.Split('.');
        var numbers = new int[4]; // Missing numbers are 0, so 1.2 equals 1.2.0.
        for (var i = 0; i < parts.Length; i++)
        {
            if (!int.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out numbers[i]))
            {
                return false;
            }
        }

        var preRelease = match.Groups["pre"];
        version = new ReleaseVersion(match.Groups["version"].Value, numbers, preRelease.Success ? preRelease.Value.Split('.') : []);
        return true;
    }

    /// <inheritdoc />
    public int CompareTo(ReleaseVersion? other)
    {
        if (other is null)
        {
            return 1;
        }

        var order = _numbers.AsSpan().SequenceCompareTo(other._numbers);
        if (order != 0)
        {
            return order;
        }

        if (_preRelease.Length == 0 || other._preRelease.Length == 0)
        {
            // The one without a pre-release part is the release itself, which is newer.
            return other._preRelease.Length.CompareTo(_preRelease.Length);
        }

        for (var i = 0; i < Math.Min(_preRelease.Length, other._preRelease.Length); i++)
        {
            order = CompareIdentifiers(_preRelease[i], other._preRelease[i]);
            if (order != 0)
            {
                return order;
            }
        }

        return _preRelease.Length.CompareTo(other._preRelease.Length);
    }

    /// <inheritdoc />
    public override string ToString() => Text;

    /// <summary>Compares two pre-release identifiers: numbers by value, and before any text.</summary>
    private static int CompareIdentifiers(string a, string b)
    {
        var aIsNumber = int.TryParse(a, NumberStyles.None, CultureInfo.InvariantCulture, out var aNumber);
        var bIsNumber = int.TryParse(b, NumberStyles.None, CultureInfo.InvariantCulture, out var bNumber);
        return (aIsNumber, bIsNumber) switch
        {
            (true, true) => aNumber.CompareTo(bNumber),
            (true, false) => -1,
            (false, true) => 1,
            _ => string.CompareOrdinal(a, b),
        };
    }

    [GeneratedRegex(@"\A[vV]?(?<version>(?<numbers>[0-9]+(\.[0-9]+){1,3})(-(?<pre>[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*))?)(\+[0-9A-Za-z.-]+)?\z",
        RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture)]
    private static partial Regex Pattern();
}
