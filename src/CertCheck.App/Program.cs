using Avalonia;
using CertCheck.App.Services;

namespace CertCheck.App;

/// <summary>Entry point of the desktop app.</summary>
internal static class Program
{
    /// <summary>Starts the app with the classic desktop lifetime and runs it until it shuts down.</summary>
    /// <param name="args">The command-line arguments.</param>
    [STAThread]
    public static void Main(string[] args)
    {
        NativeFontLibraries.Prepare();
        BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
    }

    /// <summary>
    /// Configures the Avalonia app: platform detection, the Inter font and logging to trace output. The Avalonia
    /// designer also looks for this method by name.
    /// </summary>
    /// <returns>The configured app builder.</returns>
    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .WithInterFont()
            .LogToTrace();
}
