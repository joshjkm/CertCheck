using System.Net;
using System.Net.Sockets;
using CertCheck.App.Services;
using CertCheck.Core.Revocation;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.App.Tests;

/// <summary>
/// <see cref="IPlatformServices"/> fake that returns preset files and a preset folder instead of showing dialogs, and
/// records what is copied and opened.
/// </summary>
public sealed class FakePlatformServices : IPlatformServices
{
    /// <summary>Gets the files <see cref="OpenFilesAsync"/> returns, as if the user had picked them.</summary>
    public List<PickedFile> FilesToOpen { get; } = [];
    /// <summary>
    /// Gets the problems <see cref="OpenFilesAsync"/> returns, as if some of the picked files couldn't be read.
    /// </summary>
    public List<string> ProblemsToReport { get; } = [];
    /// <summary>
    /// Gets or sets the folder <see cref="PickFolderAsync"/> returns; <see langword="null"/> means the user cancelled.
    /// </summary>
    public string? FolderToPick { get; set; }
    /// <summary>
    /// Gets the text last copied with <see cref="CopyTextAsync"/>, or <see langword="null"/> when nothing was copied.
    /// </summary>
    public string? Clipboard { get; private set; }
    /// <summary>
    /// Gets or sets the exception the pickers and the clipboard fail with, or <see langword="null"/> when they work.
    /// </summary>
    public Exception? Failure { get; set; }
    /// <summary>Gets the folders passed to <see cref="OpenFolder"/>, in order.</summary>
    public List<string> OpenedFolders { get; } = [];

    /// <summary>
    /// Returns copies of <see cref="FilesToOpen"/> and <see cref="ProblemsToReport"/> without showing a dialog.
    /// </summary>
    /// <param name="title">The dialog title; ignored.</param>
    /// <returns>The files in <see cref="FilesToOpen"/> and the problems in <see cref="ProblemsToReport"/>.</returns>
    public Task<PickedFiles> OpenFilesAsync(string title) =>
        Failure is null ? Task.FromResult(new PickedFiles(FilesToOpen.ToList(), ProblemsToReport.ToList())) : Task.FromException<PickedFiles>(Failure);

    /// <summary>Returns <see cref="FolderToPick"/> without showing a dialog.</summary>
    /// <param name="title">The dialog title; ignored.</param>
    /// <param name="startFolder">The folder the dialog would start in; ignored.</param>
    /// <returns>The value of <see cref="FolderToPick"/>.</returns>
    public Task<string?> PickFolderAsync(string title, string? startFolder) =>
        Failure is null ? Task.FromResult(FolderToPick) : Task.FromException<string?>(Failure);

    /// <summary>Stores the text in <see cref="Clipboard"/>.</summary>
    /// <param name="text">The text to copy.</param>
    public Task CopyTextAsync(string text)
    {
        if (Failure is not null)
        {
            return Task.FromException(Failure);
        }

        Clipboard = text;
        return Task.CompletedTask;
    }

    /// <summary>Adds the folder to <see cref="OpenedFolders"/> instead of opening it.</summary>
    /// <param name="path">The folder to open.</param>
    public void OpenFolder(string path) => OpenedFolders.Add(path);

    /// <summary>Gets the links passed to <see cref="OpenUriAsync"/>, in order.</summary>
    public List<Uri> OpenedUris { get; } = [];

    /// <summary>Adds the link to <see cref="OpenedUris"/> instead of opening it.</summary>
    /// <param name="uri">The link to open.</param>
    /// <returns>true, or a failed task when <see cref="Failure"/> is set.</returns>
    public Task<bool> OpenUriAsync(Uri uri)
    {
        if (Failure is not null)
        {
            return Task.FromException<bool>(Failure);
        }

        OpenedUris.Add(uri);
        return Task.FromResult(true);
    }
}

/// <summary>
/// <see cref="IAiaDownloader"/> fake that answers from a dictionary of URLs and fails like an HTTP 404 response for any
/// other URL.
/// </summary>
/// <param name="responses">The response bodies, keyed by URL; none when <see langword="null"/>.</param>
public sealed class FakeDownloader(Dictionary<string, byte[]>? responses = null) : IAiaDownloader
{
    /// <summary>Gets the response bodies, keyed by URL; tests may add more after construction.</summary>
    public Dictionary<string, byte[]> Responses { get; } = responses ?? [];

    /// <summary>Returns the body stored for <paramref name="uri"/>.</summary>
    /// <param name="uri">The URL to download.</param>
    /// <param name="cancellationToken">Not used.</param>
    /// <returns>The stored response body.</returns>
    /// <exception cref="HttpRequestException">No body is stored for <paramref name="uri"/>.</exception>
    public Task<byte[]> DownloadAsync(Uri uri, CancellationToken cancellationToken) =>
        Responses.TryGetValue(uri.ToString(), out var data) ? Task.FromResult(data) : throw new HttpRequestException("404");
}

/// <summary>
/// <see cref="IAiaDownloader"/> fake that cancels just as the download completes: it answers with the content anyway, so
/// only what runs after the download can notice the cancellation.
/// </summary>
/// <param name="content">The response body for every URL.</param>
/// <param name="cancel">Cancels the download, as if the user pressed Cancel.</param>
public sealed class CancelledAtTheEndDownloader(byte[] content, Action cancel) : IAiaDownloader
{
    /// <summary>Cancels, then returns the content.</summary>
    /// <param name="uri">Not used.</param>
    /// <param name="cancellationToken">Not used.</param>
    /// <returns>The content.</returns>
    public Task<byte[]> DownloadAsync(Uri uri, CancellationToken cancellationToken)
    {
        cancel();
        return Task.FromResult(content);
    }
}

/// <summary>
/// <see cref="IAiaDownloader"/> fake whose downloads wait until <see cref="Release"/> is called and then answer like
/// <see cref="FakeDownloader"/>, so a test can act while a download is in progress.
/// </summary>
/// <param name="responses">The response bodies, keyed by URL.</param>
public sealed class BlockingDownloader(Dictionary<string, byte[]> responses) : IAiaDownloader
{
    private readonly TaskCompletionSource _started = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _released = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Gets a task that completes when the first download has started.</summary>
    public Task Started => _started.Task;

    /// <summary>Lets every waiting and later download complete.</summary>
    public void Release() => _released.TrySetResult();

    /// <summary>
    /// Signals <see cref="Started"/>, waits for <see cref="Release"/>, then returns the body stored for
    /// <paramref name="uri"/>.
    /// </summary>
    /// <param name="uri">The URL to download.</param>
    /// <param name="cancellationToken">Cancels the wait for <see cref="Release"/>.</param>
    /// <returns>The stored response body.</returns>
    /// <exception cref="HttpRequestException">No body is stored for <paramref name="uri"/>.</exception>
    public async Task<byte[]> DownloadAsync(Uri uri, CancellationToken cancellationToken)
    {
        _started.TrySetResult();
        await _released.Task.WaitAsync(cancellationToken);
        return responses.TryGetValue(uri.ToString(), out var data) ? data : throw new HttpRequestException("404");
    }
}

/// <summary>
/// <see cref="IRevocationTransport"/> whose requests wait until <see cref="Release"/> is called and are then passed
/// on to another transport, so a test can act while a revocation check is in progress.
/// </summary>
/// <param name="inner">The transport that answers the requests once they are released.</param>
public sealed class BlockingRevocationTransport(IRevocationTransport inner) : IRevocationTransport
{
    private readonly TaskCompletionSource _started = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _released = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Gets a task that completes when the first request has started.</summary>
    public Task Started => _started.Task;

    /// <summary>Lets every waiting and later request go through.</summary>
    public void Release() => _released.TrySetResult();

    /// <summary>
    /// Signals <see cref="Started"/>, waits for <see cref="Release"/>, then posts the request through the inner
    /// transport.
    /// </summary>
    /// <param name="responder">The OCSP responder URL.</param>
    /// <param name="request">The DER encoded OCSP request.</param>
    /// <param name="cancellationToken">Cancels the wait and the request.</param>
    /// <returns>The DER encoded OCSP response.</returns>
    public async Task<byte[]> PostOcspAsync(Uri responder, byte[] request, CancellationToken cancellationToken)
    {
        _started.TrySetResult();
        await _released.Task.WaitAsync(cancellationToken);
        return await inner.PostOcspAsync(responder, request, cancellationToken);
    }

    /// <summary>
    /// Signals <see cref="Started"/>, waits for <see cref="Release"/>, then downloads the CRL through the inner
    /// transport.
    /// </summary>
    /// <param name="location">The CRL URL.</param>
    /// <param name="cancellationToken">Cancels the wait and the download.</param>
    /// <returns>The CRL, DER or PEM encoded.</returns>
    public async Task<byte[]> GetCrlAsync(Uri location, CancellationToken cancellationToken)
    {
        _started.TrySetResult();
        await _released.Task.WaitAsync(cancellationToken);
        return await inner.GetCrlAsync(location, cancellationToken);
    }
}

/// <summary><see cref="IRevocationTransport"/> that passes requests on to the transport in use at that moment.</summary>
/// <param name="current">Returns the transport to use.</param>
public sealed class SwitchingRevocationTransport(Func<IRevocationTransport> current) : IRevocationTransport
{
    /// <inheritdoc />
    public Task<byte[]> PostOcspAsync(Uri responder, byte[] request, CancellationToken cancellationToken) =>
        current().PostOcspAsync(responder, request, cancellationToken);

    /// <inheritdoc />
    public Task<byte[]> GetCrlAsync(Uri location, CancellationToken cancellationToken) => current().GetCrlAsync(location, cancellationToken);
}

/// <summary>
/// A loopback server that accepts connections and then never sends or closes anything, so a client waits until it times
/// out or is cancelled.
/// </summary>
public sealed class SilentServer : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    /// <summary>The accepted connections, kept open until disposal; guarded by a lock on the list.</summary>
    private readonly List<TcpClient> _clients = [];
    /// <summary>The accept loop's thread, which ends when the listener is stopped.</summary>
    private readonly Thread _accepting;

    /// <summary>Starts listening on a free loopback port and accepting connections.</summary>
    public SilentServer()
    {
        _listener.Start();
        Target = $"127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";
        _accepting = ServerThread.Start("SilentServer accept", Accept);
    }

    /// <summary>Gets the server's address as <c>127.0.0.1:port</c>, for use as a scan target.</summary>
    public string Target { get; }

    /// <summary>
    /// Accepts connections and keeps them open until the listener is stopped, on a thread of its own (see
    /// <see cref="ServerThread"/>).
    /// </summary>
    private void Accept()
    {
        try
        {
            while (true)
            {
                var client = _listener.AcceptTcpClient();
                lock (_clients)
                {
                    _clients.Add(client);
                }
            }
        }
        catch (Exception ex) when (ex is ObjectDisposedException or SocketException or InvalidOperationException)
        {
            // The listener was stopped.
        }
    }

    /// <summary>Stops listening and closes every accepted connection.</summary>
    public void Dispose()
    {
        _listener.Stop();
        _accepting.Join(TimeSpan.FromSeconds(2));
        lock (_clients)
        {
            _clients.ForEach(c => c.Dispose());
        }
    }
}

/// <summary>
/// A unique folder path under the system temporary folder, deleted with its contents on disposal. The folder itself is
/// not created: the test or the code under test creates it.
/// </summary>
public sealed class TempFolder : IDisposable
{
    /// <summary>Gets the folder's full path, unique to this instance.</summary>
    public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "certcheck-app-tests", Guid.NewGuid().ToString("N"));

    /// <summary>Deletes the folder and everything in it, if it exists.</summary>
    public void Dispose()
    {
        if (Directory.Exists(Path))
        {
            Directory.Delete(Path, recursive: true);
        }
    }
}
