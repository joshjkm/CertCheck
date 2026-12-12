using CertCheck.Core;

namespace CertCheck.App.Services;

/// <summary>The app's name and version, as shown in the window title.</summary>
public static class AppInfo
{
    /// <summary>The app's name.</summary>
    public const string Name = ProductInfo.Name;

    /// <summary>
    /// Gets the app version, as set by <c>&lt;Version&gt;</c> in <c>Directory.Build.props</c> (or <c>-p:Version=</c> at
    /// build time).
    /// </summary>
    public static string Version { get; } = ProductInfo.ReadVersion(typeof(AppInfo).Assembly);

    /// <summary>Gets the main window's title: the app's name, version and a short description.</summary>
    public static string WindowTitle => $"{Name} v{Version} — SSL/TLS certificate toolkit";
}
