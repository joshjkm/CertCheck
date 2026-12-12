namespace CertCheck.App.Services;

/// <summary>A file chosen by the user, read into memory.</summary>
/// <param name="Name">The file name, without the folder.</param>
/// <param name="Content">The file's content.</param>
public sealed record PickedFile(string Name, byte[] Content);

/// <summary>The files chosen by the user that could be read, and why the others couldn't.</summary>
/// <param name="Files">The files that were read, in the order chosen.</param>
/// <param name="Problems">
/// One message per file that couldn't be read (e.g. too large, or locked by another program).
/// </param>
public sealed record PickedFiles(IReadOnlyList<PickedFile> Files, IReadOnlyList<string> Problems)
{
    /// <summary>Gets the result of a cancelled picker: no files and no problems.</summary>
    public static PickedFiles None { get; } = new([], []);
}

/// <summary>UI platform operations, abstracted so view models can be unit tested.</summary>
public interface IPlatformServices
{
    /// <summary>
    /// Lets the user choose one or more certificate or key files and reads them. A file that can't be read is skipped
    /// and listed in <see cref="PickedFiles.Problems"/>; the others are still returned.
    /// </summary>
    /// <param name="title">The title of the file picker.</param>
    /// <returns>The files read and the problems, both empty when the user cancels.</returns>
    Task<PickedFiles> OpenFilesAsync(string title);

    /// <summary>Lets the user choose a folder.</summary>
    /// <param name="title">The title of the folder picker.</param>
    /// <param name="startFolder">The folder to start in, or null for the default.</param>
    /// <returns>The local path of the chosen folder, or null when the user cancels.</returns>
    Task<string?> PickFolderAsync(string title, string? startFolder);

    /// <summary>Copies text to the clipboard.</summary>
    /// <param name="text">The text to copy.</param>
    Task CopyTextAsync(string text);

    /// <summary>Opens a folder in the operating system's file manager.</summary>
    /// <param name="path">The folder to open.</param>
    void OpenFolder(string path);
}
