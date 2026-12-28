using CertCheck.Core.Generation;

namespace CertCheck.App.Services;

/// <summary>
/// Finds the files an export has already written when a later one fails, so the message can name them: the first file
/// holds the private key.
/// </summary>
/// <param name="folder">The output folder; it doesn't have to exist.</param>
/// <param name="localTime">The local time in the export's file names (see <see cref="CertFileNaming"/>).</param>
internal sealed class WrittenFiles(string folder, DateTime localTime)
{
    /// <summary>The files with this time that were there before the export, which aren't its own.</summary>
    private readonly HashSet<string> _before = [.. Find(folder, localTime)];

    /// <summary>Describes the files written since this object was created, to append to an error message.</summary>
    /// <returns>A sentence that starts with a space, or an empty string when nothing was written.</returns>
    public string Describe()
    {
        var names = Find(folder, localTime).Where(f => !_before.Contains(f)).Select(Path.GetFileName).Order(StringComparer.Ordinal).ToList();
        return names.Count == 0 ? string.Empty
            : $" Already written to {folder} (possibly incomplete, and including the private key): {string.Join(", ", names)}. Delete what you don't need.";
    }

    /// <summary>Returns the files in the folder with the time in their name, or none when it can't be read.</summary>
    private static string[] Find(string folder, DateTime localTime)
    {
        try
        {
            return Directory.Exists(folder) ? Directory.GetFiles(folder, $"*_{CertFileNaming.Timestamp(localTime)}*") : [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }
}
