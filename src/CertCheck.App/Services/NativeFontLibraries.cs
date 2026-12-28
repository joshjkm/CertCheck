using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace CertCheck.App.Services;

/// <summary>Prepares the bundled native font library on Linux, before Avalonia uses it.</summary>
public static class NativeFontLibraries
{
    /// <summary>The bundled HarfBuzz, which shapes text for Avalonia.</summary>
    private const string HarfBuzz = "libHarfBuzzSharp.so";

    /// <summary>glibc's <c>RTLD_NOW</c>: <c>dlopen</c> resolves all of the library's symbols before it returns.</summary>
    private const int ResolveNow = 2;

    /// <summary>
    /// Loads the bundled HarfBuzz and resolves all of its symbols, on Linux; does nothing elsewhere. Call it before
    /// Avalonia starts.
    /// </summary>
    /// <remarks>
    /// Newer FreeType versions (e.g. in Ubuntu 26.04) load the system's HarfBuzz when fontconfig scans fonts that
    /// aren't in its cache yet. The bundled copy normally resolves its symbols on first use, so some of its calls would
    /// then end up in the system's copy, and the app aborts with "free(): invalid pointer". Symbols that are already
    /// resolved stay in the bundled copy.
    /// </remarks>
    /// <returns>True when the library was loaded; false when it wasn't found or this isn't Linux.</returns>
    public static bool Prepare()
    {
        if (!OperatingSystem.IsLinux())
        {
            return false;
        }

        // Where the runtime looks for the app's native libraries (for a single-file app, the folder it extracts them to).
        var folders = (AppContext.GetData("NATIVE_DLL_SEARCH_DIRECTORIES") as string ?? string.Empty)
            .Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries);
        if (folders.Select(f => Path.Combine(f, HarfBuzz)).FirstOrDefault(File.Exists) is not { } library)
        {
            return false;
        }

        try
        {
            return Open(Encoding.UTF8.GetBytes(library + "\0"), ResolveNow) != 0;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            // glibc before 2.34 has dlopen in another library. Those systems' FreeType doesn't load HarfBuzz this way.
            return false;
        }
    }

    /// <summary>glibc's <c>dlopen</c>; the file name is zero-terminated UTF-8.</summary>
    [DllImport("libc.so.6", EntryPoint = "dlopen")]
    private static extern nint Open(byte[] fileName, int flags);
}
