using Avalonia.Controls;

namespace CertCheck.App.Views;

/// <summary>
/// The DNS Lookup page, which queries any record type with CertCheck's own DNS client. Its data context is a
/// <see cref="ViewModels.DnsLookupViewModel"/>.
/// </summary>
public sealed partial class DnsLookupView : UserControl
{
    /// <summary>Initializes a new instance of the <see cref="DnsLookupView"/> class.</summary>
    public DnsLookupView() => InitializeComponent();
}
