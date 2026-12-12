namespace CertCheck.Core.Analysis;

/// <summary>
/// A downloaded data file kept in the first writable of several folders (normally the application folder, then a
/// per-user folder). The file's modification time is the time of the last successful check against its source.
/// </summary>
internal static class LocalDataFile
{
    /// <summary>Returns the copies that exist, most recently checked first.</summary>
    /// <param name="folders">The folders, most preferred first.</param>
    /// <param name="fileName">The file name of the copies.</param>
    /// <returns>The paths of the copies.</returns>
    public static IEnumerable<string> Candidates(IReadOnlyList<string> folders, string fileName) =>
        folders.Select(folder => Path.Combine(folder, fileName))
            .Where(File.Exists)
            .OrderByDescending(File.GetLastWriteTimeUtc);

    /// <summary>Returns when the copy at <paramref name="path"/> was last checked.</summary>
    /// <param name="path">The copy, or null.</param>
    /// <returns>
    /// The time of the last successful check, or <see cref="DateTimeOffset.MinValue"/> when the file is missing or
    /// can't be read.
    /// </returns>
    public static DateTimeOffset LastChecked(string? path)
    {
        try
        {
            return path is not null && File.Exists(path)
                ? new DateTimeOffset(File.GetLastWriteTimeUtc(path), TimeSpan.Zero)
                : DateTimeOffset.MinValue;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return DateTimeOffset.MinValue;
        }
    }

    /// <summary>
    /// Returns whether the copy checked at <paramref name="lastChecked"/> must be checked again: it is at least
    /// <paramref name="maxAge"/> old, or dated in the future (the clock was wrong when it was saved).
    /// </summary>
    /// <param name="lastChecked">When the copy was last checked.</param>
    /// <param name="now">The current time.</param>
    /// <param name="maxAge">How long a check stays current.</param>
    /// <returns>True when the copy must be checked again.</returns>
    public static bool IsStale(DateTimeOffset lastChecked, DateTimeOffset now, TimeSpan maxAge)
    {
        var age = now - lastChecked;
        return age < TimeSpan.Zero || age >= maxAge;
    }

    /// <summary>
    /// Writes the content to the first writable folder, through a temporary file that is then renamed over the copy,
    /// and dates it <paramref name="now"/>.
    /// </summary>
    /// <param name="folders">The folders, most preferred first.</param>
    /// <param name="fileName">The file name of the copy.</param>
    /// <param name="content">The content to write.</param>
    /// <param name="now">The time of the successful check, used as the file's modification time.</param>
    /// <returns>The path of the copy, or null when no folder can be written.</returns>
    public static string? Save(IReadOnlyList<string> folders, string fileName, byte[] content, DateTimeOffset now)
    {
        foreach (var folder in folders)
        {
            var path = Path.Combine(folder, fileName);
            var temporary = $"{path}.{Guid.NewGuid():N}.tmp";
            try
            {
                Directory.CreateDirectory(folder);
                File.WriteAllBytes(temporary, content);
                File.SetLastWriteTimeUtc(temporary, now.UtcDateTime);
                File.Move(temporary, path, overwrite: true);
                return path;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                try
                {
                    File.Delete(temporary);
                }
                catch (Exception cleanup) when (cleanup is IOException or UnauthorizedAccessException)
                {
                    // Best effort: a leftover temporary file does no harm.
                }
            }
        }

        return null;
    }

    /// <summary>
    /// Records a successful check: touches the file, or saves a copy where it can when the file is read-only.
    /// </summary>
    /// <param name="path">The copy that was checked.</param>
    /// <param name="folders">The folders, most preferred first.</param>
    /// <param name="fileName">The file name of the copy.</param>
    /// <param name="now">The time of the check.</param>
    public static void MarkChecked(string path, IReadOnlyList<string> folders, string fileName, DateTimeOffset now)
    {
        try
        {
            File.SetLastWriteTimeUtc(path, now.UtcDateTime);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            try
            {
                Save(folders, fileName, File.ReadAllBytes(path), now);
            }
            catch (Exception readError) when (readError is IOException or UnauthorizedAccessException)
            {
                // Checked again at the next start.
            }
        }
    }
}
