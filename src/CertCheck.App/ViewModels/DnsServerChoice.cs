using System.Collections.ObjectModel;
using CertCheck.App.Services;
using CertCheck.Core.Dns;
using CommunityToolkit.Mvvm.ComponentModel;

namespace CertCheck.App.ViewModels;

/// <summary>
/// The "DNS server" box on a page: empty means the system resolver; the drop-down lists the recently used servers,
/// which all DNS pages share.
/// </summary>
public sealed partial class DnsServerChoice : ObservableObject
{
    /// <summary>The text in the box when an update of the list started.</summary>
    private string? _textBeforeUpdate;

    /// <summary>Initializes a new instance of the <see cref="DnsServerChoice"/> class.</summary>
    /// <param name="history">The recently used servers, shared by every DNS page.</param>
    public DnsServerChoice(DnsServerHistory history)
    {
        History = history;

        // The drop-down empties the box when the server in it moves in the list, which would silently switch the next
        // query to the system resolver.
        history.Updating += () => _textBeforeUpdate = Text;
        history.Updated += () => Text = _textBeforeUpdate;
    }

    /// <summary>Gets the recently used servers, shared by every DNS page.</summary>
    public DnsServerHistory History { get; }

    /// <summary>Gets the servers the drop-down lists, most recent first.</summary>
    public ObservableCollection<string> Recent => History.Servers;

    /// <summary>Gets the text shown while the box is empty, e.g. "System resolver (10.0.0.1)".</summary>
    public string Placeholder => History.SystemDescription;

    /// <summary>Gets or sets the text in the box: a server address, or empty for the system resolver.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsCustom))]
    private string? _text;

    /// <summary>Gets the server to query, or null for the system resolver.</summary>
    public string? Server => string.IsNullOrWhiteSpace(Text) ? null : Text.Trim();

    /// <summary>Gets a value indicating whether a server is entered, rather than the system resolver used.</summary>
    public bool IsCustom => Server is not null;

    /// <summary>Returns resolver options that query the chosen server.</summary>
    /// <param name="template">The options to start from, or null for the defaults.</param>
    /// <returns>A copy of <paramref name="template"/> with the server set to <see cref="Server"/>.</returns>
    public DnsResolverOptions Options(DnsResolverOptions? template = null) => (template ?? new DnsResolverOptions()) with { Server = Server };

    /// <summary>
    /// Saves a server in the shared recent list; called once it has answered. The system resolver isn't stored.
    /// </summary>
    /// <param name="server">
    /// The <see cref="Server"/> the check started with: the box may have been edited since.
    /// </param>
    public void Remember(string? server) => History.Remember(server);
}
