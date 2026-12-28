using Avalonia;
using Avalonia.Headless;
using CertCheck.App.Services;
using CertCheck.App.Tests;

[assembly: AvaloniaTestApplication(typeof(TestAppBuilder))]

namespace CertCheck.App.Tests;

/// <summary>
/// Builds the Avalonia application that the headless UI tests run in; the assembly's <c>AvaloniaTestApplication</c>
/// attribute points Avalonia.Headless at this class.
/// </summary>
public static class TestAppBuilder
{
    /// <summary>
    /// Configures the real <see cref="App"/> on the headless platform, rendering with Skia (headless drawing off) so
    /// captured frames are real images, with the Inter font. Avalonia.Headless finds this method by its name.
    /// </summary>
    /// <returns>The configured application builder.</returns>
    public static AppBuilder BuildAvaloniaApp()
    {
        // Like the app's entry point: on Linux the test process can crash without it (see the method).
        NativeFontLibraries.Prepare();
        return AppBuilder.Configure<App>()
            .UseSkia()
            .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
            .WithInterFont();
    }
}
