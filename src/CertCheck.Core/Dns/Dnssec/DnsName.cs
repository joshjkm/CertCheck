using System.Globalization;
using System.Text;

namespace CertCheck.Core.Dns.Dnssec;

/// <summary>
/// A domain name as a list of labels (raw bytes, case as sent). Comparison is case-insensitive (ASCII), and
/// <see cref="CompareTo"/> is the canonical DNS name order of RFC 4034 §6.1, which NSEC chains use.
/// </summary>
public sealed class DnsName : IEquatable<DnsName>, IComparable<DnsName>
{
    /// <summary>The longest label allowed, in bytes (RFC 1035 §2.3.4).</summary>
    public const int MaxLabelLength = 63;
    /// <summary>The longest name allowed in wire format, in bytes, length bytes included (RFC 1035 §2.3.4).</summary>
    public const int MaxWireLength = 255;

    /// <summary>The root name, which has no labels.</summary>
    public static readonly DnsName Root = new([]);

    private readonly byte[][] _labels;
    /// <summary>The cached hash code: 0 until computed, since a computed one always has its lowest bit set.</summary>
    private int _hash;

    /// <summary>Initializes a new name from labels that are already checked.</summary>
    private DnsName(byte[][] labels) => _labels = labels;

    /// <summary>Builds a name from labels, leftmost first.</summary>
    /// <param name="labels">The labels, leftmost first; each one is copied.</param>
    /// <returns>The name.</returns>
    /// <exception cref="FormatException">A label is empty or too long, or the name is too long.</exception>
    public static DnsName FromLabels(IEnumerable<byte[]> labels)
    {
        var list = labels.Select(l => l.ToArray()).ToArray();
        if (list.Any(l => l.Length is 0 or > MaxLabelLength) || list.Sum(l => l.Length + 1) + 1 > MaxWireLength)
        {
            throw new FormatException("Invalid domain name: a label is empty or longer than 63 bytes, or the name is longer than 255 bytes.");
        }

        return list.Length == 0 ? Root : new DnsName(list);
    }

    /// <summary>
    /// Parses a name in presentation format ("www.example.com", "example.com.", or "." for the root), with <c>\.</c>
    /// and <c>\DDD</c> escapes.
    /// </summary>
    /// <param name="text">The name to parse; null or empty text is the root.</param>
    /// <returns>The name.</returns>
    /// <exception cref="FormatException">The text isn't a valid name.</exception>
    public static DnsName Parse(string text)
    {
        var value = (text ?? string.Empty).Trim();
        if (value is "" or ".")
        {
            return Root;
        }

        var labels = new List<byte[]>();
        var label = new List<byte>();
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (c == '\\')
            {
                if (i + 1 >= value.Length)
                {
                    throw new FormatException($"Invalid escape at the end of '{text}'.");
                }

                if (char.IsAsciiDigit(value[i + 1]))
                {
                    // \DDD: a byte as three decimal digits.
                    var code = i + 3 < value.Length && char.IsAsciiDigit(value[i + 2]) && char.IsAsciiDigit(value[i + 3])
                        ? int.Parse(value.AsSpan(i + 1, 3), NumberStyles.None, CultureInfo.InvariantCulture)
                        : 256;
                    if (code > 255)
                    {
                        throw new FormatException($"Invalid escape in '{text}'.");
                    }

                    label.Add((byte)code);
                    i += 3;
                }
                else
                {
                    label.Add((byte)value[++i]);
                }
            }
            else if (c == '.')
            {
                if (label.Count == 0 && i == value.Length - 1)
                {
                    break;
                }

                labels.Add(label.ToArray());
                label.Clear();
            }
            else if (c > 0x7E || c < 0x21)
            {
                throw new FormatException($"'{text}' contains a character that isn't allowed in a domain name.");
            }
            else
            {
                label.Add((byte)c);
            }
        }

        if (label.Count > 0)
        {
            labels.Add(label.ToArray());
        }

        return FromLabels(labels);
    }

    /// <summary>Gets the number of labels (0 for the root).</summary>
    public int LabelCount => _labels.Length;

    /// <summary>Gets a value indicating whether this is the root name.</summary>
    public bool IsRoot => _labels.Length == 0;

    /// <summary>Gets a value indicating whether the leftmost label is <c>*</c>.</summary>
    public bool IsWildcard => _labels.Length > 0 && _labels[0] is [(byte)'*'];

    /// <summary>Gets the labels, leftmost first.</summary>
    public IReadOnlyList<byte[]> Labels => _labels;

    /// <summary>Gets the name without its leftmost label.</summary>
    /// <exception cref="InvalidOperationException">The name is the root, which has no parent.</exception>
    public DnsName Parent => IsRoot ? throw new InvalidOperationException("The root has no parent.") : _labels.Length == 1 ? Root : new DnsName(_labels[1..]);

    /// <summary>Returns the ancestor with <paramref name="labelCount"/> labels (the rightmost ones).</summary>
    /// <param name="labelCount">
    /// The number of labels to keep: this name's count or more gives this name, 0 or less the root.
    /// </param>
    /// <returns>The ancestor.</returns>
    public DnsName Ancestor(int labelCount) =>
        labelCount >= _labels.Length ? this : labelCount <= 0 ? Root : new DnsName(_labels[^labelCount..]);

    /// <summary>Returns this name with <paramref name="label"/> added on the left.</summary>
    /// <param name="label">The label to add, as raw bytes.</param>
    /// <returns>The longer name.</returns>
    /// <exception cref="FormatException">The label is empty or too long, or the name gets too long.</exception>
    public DnsName Prepend(byte[] label) => FromLabels(_labels.Prepend(label));

    /// <summary>Returns this name with <paramref name="label"/> added on the left.</summary>
    /// <param name="label">The label to add, as ASCII text without escapes, e.g. <c>*</c>.</param>
    /// <returns>The longer name.</returns>
    /// <exception cref="FormatException">The label is empty or too long, or the name gets too long.</exception>
    public DnsName Prepend(string label) => Prepend(Encoding.ASCII.GetBytes(label));

    /// <summary>Returns whether this name is <paramref name="other"/> or below it.</summary>
    /// <param name="other">The possible ancestor.</param>
    /// <returns>True when this name is <paramref name="other"/> or one of its descendants.</returns>
    public bool IsAtOrBelow(DnsName other)
    {
        if (other._labels.Length > _labels.Length)
        {
            return false;
        }

        var offset = _labels.Length - other._labels.Length;
        for (var i = 0; i < other._labels.Length; i++)
        {
            if (!LabelEquals(_labels[offset + i], other._labels[i]))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Returns whether this name is strictly below <paramref name="other"/>.</summary>
    /// <param name="other">The possible ancestor.</param>
    /// <returns>True when this name is one of the descendants of <paramref name="other"/>.</returns>
    public bool IsBelow(DnsName other) => _labels.Length > other._labels.Length && IsAtOrBelow(other);

    /// <summary>Returns the name in uncompressed wire format, with the case as sent.</summary>
    /// <returns>The wire format.</returns>
    public byte[] ToWire() => Wire(lowercase: false);

    /// <summary>
    /// Returns the name in uncompressed wire format with ASCII letters lower-cased: the canonical form of RFC 4034
    /// §6.2.
    /// </summary>
    /// <returns>The canonical wire format.</returns>
    public byte[] ToCanonicalWire() => Wire(lowercase: true);

    /// <summary>Gets the length of the uncompressed wire format, in bytes.</summary>
    public int WireLength => _labels.Sum(l => l.Length + 1) + 1;

    /// <summary>
    /// Builds the uncompressed wire format, lower-casing ASCII letters when <paramref name="lowercase"/> is set.
    /// </summary>
    private byte[] Wire(bool lowercase)
    {
        var result = new byte[WireLength];
        var offset = 0;
        foreach (var label in _labels)
        {
            result[offset++] = (byte)label.Length;
            for (var i = 0; i < label.Length; i++)
            {
                result[offset++] = lowercase ? Lower(label[i]) : label[i];
            }
        }

        return result;
    }

    /// <summary>Returns the name with ASCII letters lower-cased, for display and dictionary keys.</summary>
    /// <returns>The lower-case name.</returns>
    public DnsName ToLower() => new(_labels.Select(l => l.Select(Lower).ToArray()).ToArray());

    /// <summary>
    /// Returns the name in presentation format without the trailing dot ("." for the root), with special and
    /// non-printable characters escaped.
    /// </summary>
    /// <returns>The presentation text.</returns>
    public override string ToString()
    {
        if (IsRoot)
        {
            return ".";
        }

        var text = new StringBuilder();
        foreach (var label in _labels)
        {
            if (text.Length > 0)
            {
                text.Append('.');
            }

            foreach (var b in label)
            {
                if (b is (byte)'.' or (byte)'\\' or (byte)'"' or (byte)'(' or (byte)')' or (byte)';' or (byte)'@' or (byte)'$')
                {
                    text.Append('\\').Append((char)b);
                }
                else if (b is < 0x21 or > 0x7E)
                {
                    text.Append('\\').Append(b.ToString("D3", CultureInfo.InvariantCulture));
                }
                else
                {
                    text.Append((char)b);
                }
            }
        }

        return text.ToString();
    }

    /// <summary>
    /// Returns the name in presentation format with the trailing dot, zone-file style: "example.com." or ".".
    /// </summary>
    /// <returns>The presentation text.</returns>
    public string ToFqdn() => IsRoot ? "." : ToString() + ".";

    /// <summary>
    /// Returns whether <paramref name="other"/> is the same name, comparing ASCII letters case-insensitively.
    /// </summary>
    /// <param name="other">The name to compare with.</param>
    /// <returns>True when the names are equal.</returns>
    public bool Equals(DnsName? other) =>
        other is not null && other._labels.Length == _labels.Length && IsAtOrBelow(other);

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is DnsName other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode()
    {
        if (_hash == 0)
        {
            var hash = new HashCode();
            foreach (var label in _labels)
            {
                foreach (var b in label)
                {
                    hash.Add(Lower(b));
                }

                hash.Add(-1);
            }

            _hash = hash.ToHashCode() | 1;
        }

        return _hash;
    }

    /// <summary>
    /// Compares names in canonical DNS name order (RFC 4034 §6.1): by labels from the right, each compared as
    /// lower-cased octets.
    /// </summary>
    /// <param name="other">The name to compare with; null sorts first.</param>
    /// <returns>
    /// Less than zero when this name sorts before <paramref name="other"/>, zero when they are equal, and greater than
    /// zero when it sorts after.
    /// </returns>
    public int CompareTo(DnsName? other)
    {
        if (other is null)
        {
            return 1;
        }

        for (int i = _labels.Length - 1, j = other._labels.Length - 1; i >= 0 || j >= 0; i--, j--)
        {
            if (i < 0)
            {
                return -1;
            }

            if (j < 0)
            {
                return 1;
            }

            var compared = CompareLabels(_labels[i], other._labels[j]);
            if (compared != 0)
            {
                return compared;
            }
        }

        return 0;
    }

    /// <summary>Returns whether two names are equal, ignoring ASCII case; two nulls are equal.</summary>
    /// <param name="a">The first name.</param>
    /// <param name="b">The second name.</param>
    /// <returns>True when the names are equal.</returns>
    public static bool operator ==(DnsName? a, DnsName? b) => a is null ? b is null : a.Equals(b);

    /// <summary>Returns whether two names differ, ignoring ASCII case.</summary>
    /// <param name="a">The first name.</param>
    /// <param name="b">The second name.</param>
    /// <returns>True when the names differ.</returns>
    public static bool operator !=(DnsName? a, DnsName? b) => !(a == b);

    /// <summary>
    /// Compares two labels as lower-cased octet strings; a label that is a prefix of the other sorts first.
    /// </summary>
    private static int CompareLabels(byte[] a, byte[] b)
    {
        for (var k = 0; k < a.Length && k < b.Length; k++)
        {
            var compared = Lower(a[k]).CompareTo(Lower(b[k]));
            if (compared != 0)
            {
                return compared;
            }
        }

        return a.Length.CompareTo(b.Length);
    }

    /// <summary>Returns whether two labels are equal, ignoring ASCII case.</summary>
    private static bool LabelEquals(byte[] a, byte[] b)
    {
        if (a.Length != b.Length)
        {
            return false;
        }

        for (var k = 0; k < a.Length; k++)
        {
            if (Lower(a[k]) != Lower(b[k]))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Lower-cases an ASCII letter; other bytes are returned unchanged.</summary>
    /// <param name="b">The byte to convert.</param>
    /// <returns>The lower-cased byte.</returns>
    internal static byte Lower(byte b) => b is >= (byte)'A' and <= (byte)'Z' ? (byte)(b + 32) : b;
}
