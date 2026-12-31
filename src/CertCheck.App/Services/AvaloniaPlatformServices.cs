using System.Diagnostics;
using Avalonia.Controls;
using Avalonia.Input.Platform;
using Avalonia.Platform.Storage;

namespace CertCheck.App.Services;

/// <summary>
/// <see cref="IPlatformServices"/> implemented with Avalonia's storage provider and clipboard, and the operating
/// system's file manager.
/// </summary>
/// <param name="topLevel">
/// Returns the window whose storage provider and clipboard are used, or null while there is none.
/// </param>
public sealed class AvaloniaPlatformServices(Func<TopLevel?> topLevel) : IPlatformServices
{
    /// <summary>The largest file accepted as a certificate or key file (5 MiB).</summary>
    private const long MaxFileBytes = 5 * 1024 * 1024;

    private static readonly FilePickerFileType CertificateFiles = new("Certificates and keys")
    {
        Patterns = ["*.pem", "*.crt", "*.cer", "*.der", "*.key", "*.p7b", "*.p7c", "*.ca-bundle", "*.txt"],
    };

    /// <inheritdoc />
    public async Task<PickedFiles> OpenFilesAsync(string title)
    {
        var storage = topLevel()?.StorageProvider;
        if (storage is null)
        {
            return PickedFiles.None;
        }

        var files = await storage.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = title,
            AllowMultiple = true,
            FileTypeFilter = [CertificateFiles, FilePickerFileTypes.All],
        });

        return await ReadAllAsync(files);
    }

    /// <summary>
    /// Reads picked or dropped files into memory, skipping the ones that can't be read (too large, locked, removed or
    /// not accessible) so that the others are still loaded.
    /// </summary>
    /// <param name="files">The files to read.</param>
    /// <returns>The files read, and one message per file that couldn't be.</returns>
    internal static async Task<PickedFiles> ReadAllAsync(IEnumerable<IStorageFile> files)
    {
        var read = new List<PickedFile>();
        var problems = new List<string>();
        foreach (var file in files)
        {
            try
            {
                read.Add(await ReadAsync(file));
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                problems.Add(ex.Message.Contains(file.Name, StringComparison.OrdinalIgnoreCase) ? ex.Message : $"{file.Name}: {ex.Message}");
            }
        }

        return new PickedFiles(read, problems);
    }

    /// <summary>Reads a picked or dropped file into memory.</summary>
    /// <param name="file">The file to read.</param>
    /// <returns>The file's name and content.</returns>
    /// <exception cref="InvalidDataException">The file is larger than <see cref="MaxFileBytes"/>.</exception>
    internal static async Task<PickedFile> ReadAsync(IStorageFile file)
    {
        await using var stream = await file.OpenReadAsync();
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(chunk)) > 0)
        {
            buffer.Write(chunk, 0, read);
            if (buffer.Length > MaxFileBytes)
            {
                throw new InvalidDataException($"{file.Name} is too large to be a certificate or key file.");
            }
        }

        return new PickedFile(file.Name, buffer.ToArray());
    }

    /// <inheritdoc />
    public async Task<string?> PickFolderAsync(string title, string? startFolder)
    {
        var storage = topLevel()?.StorageProvider;
        if (storage is null)
        {
            return null;
        }

        IStorageFolder? start = null;
        if (!string.IsNullOrEmpty(startFolder) && Directory.Exists(startFolder))
        {
            start = await storage.TryGetFolderFromPathAsync(startFolder);
        }

        var folders = await storage.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = title,
            AllowMultiple = false,
            SuggestedStartLocation = start,
        });

        return folders.Count == 0 ? null : folders[0].TryGetLocalPath();
    }

    /// <inheritdoc />
    public async Task CopyTextAsync(string text)
    {
        var clipboard = topLevel()?.Clipboard;
        if (clipboard is not null)
        {
            await clipboard.SetTextAsync(text);
        }
    }

    /// <inheritdoc />
    public async Task<bool> OpenUriAsync(Uri uri) => topLevel()?.Launcher is { } launcher && await launcher.LaunchUriAsync(uri);

    /// <summary>
    /// Opens a folder in Explorer on Windows, with <c>open</c> on macOS and with <c>xdg-open</c> elsewhere. Best
    /// effort: does nothing when the folder does not exist or the file manager cannot be started.
    /// </summary>
    /// <param name="path">The folder to open.</param>
    public void OpenFolder(string path)
    {
        if (!Directory.Exists(path))
        {
            return;
        }

        try
        {
            if (OperatingSystem.IsWindows())
            {
                Process.Start(new ProcessStartInfo("explorer.exe", $"\"{path}\"") { UseShellExecute = true });
            }
            else if (OperatingSystem.IsMacOS())
            {
                Process.Start("open", [path]);
            }
            else
            {
                Process.Start("xdg-open", [path]);
            }
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            // Opening a file manager is best effort.
        }
    }
}
