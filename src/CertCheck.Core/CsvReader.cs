using System.Text;

namespace CertCheck.Core;

/// <summary>
/// Reads CSV (RFC 4180): fields separated by commas, optionally quoted, <c>""</c> for a quote inside a quoted field,
/// and records ending in CRLF, LF or CR. A quoted field may span lines.
/// </summary>
internal static class CsvReader
{
    /// <summary>Reads the records of <paramref name="text"/>, each a list of fields. Blank lines are skipped.</summary>
    /// <param name="text">The CSV text.</param>
    /// <returns>The records, produced lazily as they are enumerated.</returns>
    /// <exception cref="InvalidDataException">
    /// A quoted field isn't closed (thrown when enumeration reaches the end).
    /// </exception>
    public static IEnumerable<IReadOnlyList<string>> Read(string text)
    {
        var fields = new List<string>();
        var field = new StringBuilder();
        var quoted = false;
        var fieldStarted = false;
        var i = 0;
        while (i < text.Length)
        {
            var c = text[i];
            if (quoted)
            {
                if (c == '"')
                {
                    if (i + 1 < text.Length && text[i + 1] == '"')
                    {
                        field.Append('"');
                        i += 2;
                        continue;
                    }

                    quoted = false;
                }
                else
                {
                    field.Append(c);
                }

                i++;
                continue;
            }

            switch (c)
            {
                case '"' when field.Length == 0:
                    quoted = true;
                    fieldStarted = true;
                    break;
                case ',':
                    fields.Add(field.ToString());
                    field.Clear();
                    fieldStarted = true;
                    break;
                case '\r' or '\n':
                    if (c == '\r' && i + 1 < text.Length && text[i + 1] == '\n')
                    {
                        i++;
                    }

                    if (fieldStarted || field.Length > 0 || fields.Count > 0)
                    {
                        fields.Add(field.ToString());
                        yield return fields;
                    }

                    fields = [];
                    field.Clear();
                    fieldStarted = false;
                    break;
                default:
                    field.Append(c);
                    fieldStarted = true;
                    break;
            }

            i++;
        }

        if (quoted)
        {
            throw new InvalidDataException("The CSV ends inside a quoted field.");
        }

        if (fieldStarted || field.Length > 0 || fields.Count > 0)
        {
            fields.Add(field.ToString());
            yield return fields;
        }
    }
}
