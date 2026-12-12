using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Platform.Storage;
using CertCheck.App.Services;
using CertCheck.App.ViewModels;

namespace CertCheck.App.Views;

/// <summary>
/// The Verify &amp; Build PFX page, which checks a certificate, its chain and private key and builds a PFX. Its data
/// context is a <see cref="VerifyViewModel"/>.
/// </summary>
public sealed partial class VerifyView : UserControl
{
    /// <summary>
    /// Initializes a new instance of the <see cref="VerifyView"/> class, accepting files dropped anywhere on the page.
    /// </summary>
    public VerifyView()
    {
        InitializeComponent();
        DragDrop.SetAllowDrop(this, true);
        AddHandler(DragDrop.DragOverEvent, OnDragOver);
        AddHandler(DragDrop.DropEvent, OnDrop);
    }

    /// <summary>Accepts a drag as a copy when it carries files.</summary>
    private static void OnDragOver(object? sender, DragEventArgs e) =>
        e.DragEffects = e.DataTransfer.TryGetFiles() is { Length: > 0 } ? DragDropEffects.Copy : DragDropEffects.None;

    /// <summary>
    /// Reads the dropped files and adds them to the inputs. Files that cannot be read are skipped and reported with the
    /// result; any other failure is shown on the page instead of ending the app, since nothing awaits this handler.
    /// </summary>
    private async void OnDrop(object? sender, DragEventArgs e)
    {
        if (DataContext is not VerifyViewModel vm || e.DataTransfer.TryGetFiles() is not { Length: > 0 } items)
        {
            return;
        }

        try
        {
            var picked = await AvaloniaPlatformServices.ReadAllAsync(items.OfType<IStorageFile>());
            await vm.LoadFilesAsync(picked.Files, picked.Problems);
        }
        catch (Exception ex)
        {
            vm.InputMessage = $"The dropped files could not be loaded: {ex.Message}";
        }
    }
}
