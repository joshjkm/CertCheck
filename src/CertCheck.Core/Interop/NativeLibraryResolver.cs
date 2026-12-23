using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace CertCheck.Core.Interop;

/// <summary>
/// Locates and loads the OpenSSL 3.x / 4.x shared libraries (libcrypto and libssl) for the current platform.
/// </summary>
/// <remarks>
/// The P/Invoke declarations use logical library names, which are mapped here to the real, versioned library files, so
/// the same build works with OpenSSL 3 and OpenSSL 4 on Windows, Linux and macOS.
/// Search order:
/// <list type="number">
/// <item>Directory in the <c>CERTCHECK_OPENSSL_DIR</c> environment variable.</item>
/// <item>The application directory (bundled DLLs) and <c>runtimes/&lt;rid&gt;/native</c>.</item>
/// <item>The operating system's default library search (PATH / ld.so cache).</item>
/// <item>Well known install locations (e.g. <c>C:\Program Files\OpenSSL-Win64\bin</c>, Homebrew).</item>
/// </list>
/// Newer major versions are preferred within each location.
/// </remarks>
internal static class NativeLibraryResolver
{
    /// <summary>Logical name of libcrypto in the P/Invoke declarations.</summary>
    internal const string CryptoLibraryName = "certcheck-openssl-crypto";
    /// <summary>Logical name of libssl in the P/Invoke declarations.</summary>
    internal const string SslLibraryName = "certcheck-openssl-ssl";
    /// <summary>Environment variable naming a folder to load OpenSSL from before any other location.</summary>
    internal const string DirectoryEnvironmentVariable = "CERTCHECK_OPENSSL_DIR";

    /// <summary>OpenSSL major versions that can be loaded, newest (preferred) first.</summary>
    private static readonly int[] SupportedMajorVersions = [4, 3];
    private static readonly Lock Gate = new();

    // Read outside the lock. Volatile, and set after the results below, so a thread that sees true also sees them.
    private static volatile bool _attempted;
    private static nint _crypto;
    private static nint _ssl;
    private static string? _cryptoPath;
    private static string? _sslPath;
    /// <summary>Why loading failed, or null after a successful load.</summary>
    private static string? _failure;
    /// <summary>Every library file tried, for the error message when none could be loaded.</summary>
    private static readonly List<string> Attempts = [];

    /// <summary>
    /// Registers the DLL import resolver when the assembly is loaded, so every P/Invoke call to the logical library
    /// names goes through <see cref="Resolve"/>.
    /// </summary>
#pragma warning disable CA2255 // Meant for applications: this library is only used by CertCheck, and its P/Invokes need the resolver first.
    [ModuleInitializer]
#pragma warning restore CA2255
    internal static void Register()
    {
        NativeLibrary.SetDllImportResolver(typeof(NativeLibraryResolver).Assembly, Resolve);
    }

    /// <summary>
    /// Gets the full path of the loaded libcrypto (or its file name, marked as found on the system search path),
    /// loading OpenSSL first if needed; null when loading failed.
    /// </summary>
    internal static string? CryptoPath { get { EnsureLoaded(); return _cryptoPath; } }

    /// <summary>
    /// Gets the full path of the loaded libssl (or its file name, marked as found on the system search path), loading
    /// OpenSSL first if needed; null when loading failed.
    /// </summary>
    internal static string? SslPath { get { EnsureLoaded(); return _sslPath; } }

    /// <summary>Loads OpenSSL, unless that was already attempted, and reports whether it is loaded.</summary>
    /// <param name="error">Receives why OpenSSL could not be loaded, or null when it is loaded.</param>
    /// <returns>True when both libraries are loaded.</returns>
    internal static bool TryEnsureLoaded(out string? error)
    {
        EnsureLoaded();
        error = _failure;
        return _failure is null;
    }

    /// <summary>
    /// Maps the logical library names to the loaded libraries; any other name returns zero, so the runtime's default
    /// search handles it.
    /// </summary>
    /// <exception cref="DllNotFoundException">OpenSSL could not be loaded.</exception>
    private static nint Resolve(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
    {
        if (libraryName != CryptoLibraryName && libraryName != SslLibraryName)
        {
            return 0;
        }

        EnsureLoaded();
        if (_failure is not null)
        {
            throw new DllNotFoundException(_failure);
        }

        return libraryName == CryptoLibraryName ? _crypto : _ssl;
    }

    /// <summary>
    /// Loads the libraries once per process; later calls return at once, whether or not loading succeeded.
    /// </summary>
    private static void EnsureLoaded()
    {
        if (_attempted)
        {
            return;
        }

        lock (Gate)
        {
            if (_attempted)
            {
                return;
            }

            _failure = Attempt(LoadCore);
            _attempted = true;
        }
    }

    /// <summary>
    /// Runs <paramref name="load"/> and returns its failure message, or the exception's when it throws, so a crash
    /// while loading is reported as a failure instead of passing for success with nothing loaded.
    /// </summary>
    /// <param name="load">The load function; returns null on success, otherwise why loading failed.</param>
    /// <returns>Null on success, otherwise why loading failed.</returns>
    internal static string? Attempt(Func<string?> load)
    {
        try
        {
            return load();
        }
        catch (Exception ex)
        {
            return $"OpenSSL could not be loaded: {ex.Message}";
        }
    }

    /// <summary>
    /// Loads the first usable pair of libraries; returns null on success, otherwise why none could be loaded.
    /// </summary>
    private static string? LoadCore()
    {
        foreach (var directory in CandidateDirectories())
        {
            foreach (var major in SupportedMajorVersions)
            {
                var (cryptoName, sslName) = LibraryFileNames(major);
                var cryptoCandidate = directory is null ? cryptoName : Path.Combine(directory, cryptoName);
                var sslCandidate = directory is null ? sslName : Path.Combine(directory, sslName);

                if (directory is not null && !File.Exists(cryptoCandidate))
                {
                    continue;
                }

                Attempts.Add(cryptoCandidate);
                if (!NativeLibrary.TryLoad(cryptoCandidate, out var crypto))
                {
                    continue;
                }

                if (!NativeLibrary.TryLoad(sslCandidate, out var ssl))
                {
                    NativeLibrary.Free(crypto);
                    continue;
                }

                _crypto = crypto;
                _ssl = ssl;
                _cryptoPath = ResolveLoadedPath(cryptoCandidate, directory);
                _sslPath = ResolveLoadedPath(sslCandidate, directory);
                return null;
            }
        }

        return
            "OpenSSL 3.x or 4.x could not be found. Install OpenSSL (on Windows the 'Win64 OpenSSL' package " +
            "installs to C:\\Program Files\\OpenSSL-Win64), copy libcrypto/libssl next to CertCheck, or set the " +
            $"{DirectoryEnvironmentVariable} environment variable to the folder containing them. Tried: " +
            string.Join(", ", Attempts.Distinct());
    }

    /// <summary>
    /// Returns the path to report for a loaded library: its full path, or its file name marked as found on the system
    /// search path when <paramref name="directory"/> is null.
    /// </summary>
    private static string ResolveLoadedPath(string candidate, string? directory) =>
        directory is null ? candidate + " (system search path)" : Path.GetFullPath(candidate);

    /// <summary>
    /// Returns the libcrypto and libssl file names of an OpenSSL major version on the current platform, e.g.
    /// <c>libcrypto-3-x64.dll</c> (no architecture suffix on 32-bit Windows), <c>libcrypto.3.dylib</c> or
    /// <c>libcrypto.so.3</c>.
    /// </summary>
    private static (string Crypto, string Ssl) LibraryFileNames(int major)
    {
        if (OperatingSystem.IsWindows())
        {
            var suffix = RuntimeInformation.ProcessArchitecture switch
            {
                Architecture.Arm64 => "-arm64",
                Architecture.X86 => string.Empty,
                _ => "-x64",
            };
            return ($"libcrypto-{major}{suffix}.dll", $"libssl-{major}{suffix}.dll");
        }

        if (OperatingSystem.IsMacOS())
        {
            return ($"libcrypto.{major}.dylib", $"libssl.{major}.dylib");
        }

        return ($"libcrypto.so.{major}", $"libssl.so.{major}");
    }

    /// <summary>
    /// Yields directories to probe, in search order; <c>null</c> means "let the OS search by file name".
    /// </summary>
    private static IEnumerable<string?> CandidateDirectories()
    {
        var fromEnvironment = Environment.GetEnvironmentVariable(DirectoryEnvironmentVariable);
        if (!string.IsNullOrWhiteSpace(fromEnvironment) && Directory.Exists(fromEnvironment))
        {
            // Made absolute: Windows' LOAD_WITH_ALTERED_SEARCH_PATH, used when loading by path, is undefined for
            // relative paths.
            yield return Path.GetFullPath(fromEnvironment);
        }

        var baseDirectory = AppContext.BaseDirectory;
        yield return baseDirectory;
        yield return Path.Combine(baseDirectory, "runtimes", RuntimeInformation.RuntimeIdentifier, "native");

        yield return null;

        if (OperatingSystem.IsWindows())
        {
            foreach (var root in new[]
                     {
                         Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                         Environment.GetEnvironmentVariable("ProgramW6432"),
                     }.Where(p => !string.IsNullOrEmpty(p)).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                yield return Path.Combine(root!, "OpenSSL-Win64", "bin");
                yield return Path.Combine(root!, "OpenSSL-Win64");
                yield return Path.Combine(root!, "OpenSSL", "bin");
                yield return Path.Combine(root!, "FireDaemon OpenSSL 3", "bin");
                yield return Path.Combine(root!, "Git", "mingw64", "bin");
            }
        }
        else if (OperatingSystem.IsMacOS())
        {
            yield return "/opt/homebrew/opt/openssl@3/lib";
            yield return "/usr/local/opt/openssl@3/lib";
            yield return "/opt/homebrew/lib";
            yield return "/usr/local/lib";
        }
        else
        {
            yield return "/usr/local/lib64";
            yield return "/usr/local/lib";
            yield return "/usr/lib64";
        }
    }
}
