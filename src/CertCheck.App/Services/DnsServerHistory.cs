using System.Collections.ObjectModel;
using CertCheck.Core.Dns;

namespace CertCheck.App.Services;

/// <summary>
/// The recently used DNS servers, shared by every page that queries DNS and saved in the settings file. The system
/// resolver (no server entered) is never stored.
/// </summary>
public sealed class DnsServerHistory
{
    /// <summary>The most servers remembered.</summary>
    public const int MaxEntries = 8;

    private readonly ISettingsStore _settings;
    private readonly Lazy<string> _systemDescription;

    /// <summary>Initializes a new instance of the <see cref="DnsServerHistory"/> class from the saved list.</summary>
    /// <param name="settings">The settings that hold the list; saved whenever it changes.</param>
    /// <param name="describeSystem">
    /// Describes the system resolver, called once on first use (defaults to
    /// <see cref="DnsClientResolver.DescribeSystem"/>).
    /// </param>
    public DnsServerHistory(ISettingsStore settings, Func<string>? describeSystem = null)
    {
        _settings = settings;
        _systemDescription = new Lazy<string>(describeSystem ?? (() => DnsClientResolver.DescribeSystem()));
        foreach (var server in settings.Settings.RecentDnsServers.Take(MaxEntries))
        {
            Servers.Add(server);
        }
    }

    /// <summary>Gets the recently used servers in their canonical form, most recent first.</summary>
    public ObservableCollection<string> Servers { get; } = [];

    /// <summary>
    /// Occurs before <see cref="Servers"/> is updated. A drop-down bound to the list drops its selection, and with it the
    /// text of its box, when that server moves or is removed.
    /// </summary>
    public event Action? Updating;

    /// <summary>Occurs after <see cref="Servers"/> was updated.</summary>
    public event Action? Updated;

    /// <summary>Gets a description of the system resolver, e.g. <c>System resolver (10.0.0.1, 10.0.0.2)</c>.</summary>
    public string SystemDescription => _systemDescription.Value;

    /// <summary>
    /// Moves a server to the top of the list (in its canonical form) and saves the settings. The system resolver and
    /// text that is not a valid server are ignored.
    /// </summary>
    /// <param name="server">The server as entered; null or empty for the system resolver.</param>
    public void Remember(string? server)
    {
        string text;
        try
        {
            var parsed = DnsServerAddress.Parse(server);
            if (parsed.IsSystem)
            {
                return;
            }

            text = parsed.Text;
        }
        catch (DnsInputException)
        {
            return;
        }

        var recent = _settings.Settings.RecentDnsServers;
        recent.RemoveAll(s => string.Equals(s, text, StringComparison.OrdinalIgnoreCase));
        recent.Insert(0, text);
        if (recent.Count > MaxEntries)
        {
            recent.RemoveRange(MaxEntries, recent.Count - MaxEntries);
        }

        _settings.Save();

        Updating?.Invoke();
        try
        {
            MoveToTop(text);
        }
        finally
        {
            Updated?.Invoke();
        }
    }

    /// <summary>Moves a server to the top of <see cref="Servers"/>, adding it if needed, and trims the list.</summary>
    private void MoveToTop(string text)
    {
        var existing = Servers.ToList().FindIndex(s => string.Equals(s, text, StringComparison.OrdinalIgnoreCase));
        if (existing > 0)
        {
            Servers.Move(existing, 0);
        }
        else if (existing < 0)
        {
            Servers.Insert(0, text);
        }

        if (!string.Equals(Servers[0], text, StringComparison.Ordinal))
        {
            Servers[0] = text;
        }

        while (Servers.Count > MaxEntries)
        {
            Servers.RemoveAt(Servers.Count - 1);
        }
    }
}
