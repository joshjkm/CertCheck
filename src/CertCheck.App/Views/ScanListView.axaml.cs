using Avalonia.Controls;
using CertCheck.App.ViewModels;

namespace CertCheck.App.Views;

/// <summary>
/// The Scan List page, which scans a list of hosts in one go. Its data context is a <see cref="ScanListViewModel"/>.
/// </summary>
public sealed partial class ScanListView : UserControl
{
    /// <summary>
    /// Initializes a new instance of the <see cref="ScanListView"/> class. The list is saved to the settings when its
    /// text box loses focus.
    /// </summary>
    public ScanListView()
    {
        InitializeComponent();
        ListTextBox.LostFocus += (_, _) => (DataContext as ScanListViewModel)?.SaveList();
    }
}
