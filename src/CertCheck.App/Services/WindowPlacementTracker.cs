using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;

namespace CertCheck.App.Services;

/// <summary>A screen's usable area in pixels and its scaling (pixels per device-independent unit).</summary>
/// <param name="WorkingArea">The screen's area not taken by the taskbar or dock, in pixels.</param>
/// <param name="Scaling">The screen's scaling, in pixels per device-independent unit.</param>
/// <param name="IsPrimary">Whether this is the primary screen.</param>
public readonly record struct ScreenArea(PixelRect WorkingArea, double Scaling, bool IsPrimary = false);

/// <summary>
/// Restores the main window's size, position and maximized state at startup and records them on close.
/// </summary>
public static class WindowPlacementTracker
{
    /// <summary>
    /// The width in pixels of the window's top edge (its title bar) that must be on a screen for the saved position to
    /// be reused, so the window can always be grabbed and moved. Otherwise the window is centered.
    /// </summary>
    private const int MinVisibleWidth = 120;
    /// <summary>The height in pixels of the top edge that must be on that screen.</summary>
    private const int MinVisibleHeight = 24;
    /// <summary>The height in pixels of the top edge that is checked for being on a screen.</summary>
    private const int TitleBarPixels = 32;

    /// <summary>Allowance for the frame left and right of the client area, in device-independent units.</summary>
    private const double FrameWidth = 16;
    /// <summary>
    /// Allowance for the title bar and frame above and below the client area, in device-independent units.
    /// </summary>
    private const double FrameHeight = 40;

    /// <summary>
    /// How far, in pixels, the window may hang past the right or bottom edge of the screen before it is moved back onto
    /// the screen.
    /// </summary>
    private const int OverflowTolerance = 48;

    /// <summary>
    /// Restores the saved placement of a window that has not been shown yet, then keeps track of its restored (not
    /// maximized) bounds and saves them, with whether it was maximized, when the window closes.
    /// </summary>
    /// <param name="window">The main window, not shown yet.</param>
    /// <param name="store">The settings store the placement is read from and saved to.</param>
    public static void Attach(Window window, ISettingsStore store)
    {
        var normal = Restore(window, store.Settings.Window);
        var lastState = window.WindowState;
        var maximizedBeforeMinimize = false;

        void CaptureNormalBounds()
        {
            if (window.WindowState == WindowState.Normal && window.IsVisible && window.ClientSize is { Width: > 0, Height: > 0 } size)
            {
                normal = new WindowPlacement { Width = size.Width, Height = size.Height, X = window.Position.X, Y = window.Position.Y };
            }
        }

        // Posted, so that a maximize has fully settled before deciding whether these are the restored bounds.
        void Schedule() => Dispatcher.UIThread.Post(CaptureNormalBounds, DispatcherPriority.Background);

        window.PositionChanged += (_, _) => Schedule();
        window.PropertyChanged += (_, e) =>
        {
            if (e.Property == TopLevel.ClientSizeProperty)
            {
                Schedule();
            }
            else if (e.Property == Window.WindowStateProperty)
            {
                if (window.WindowState == WindowState.Minimized)
                {
                    maximizedBeforeMinimize = lastState == WindowState.Maximized;
                }

                lastState = window.WindowState;
            }
        };

        window.Closing += (_, _) =>
        {
            CaptureNormalBounds();
            normal.Maximized = window.WindowState == WindowState.Maximized ||
                               (window.WindowState == WindowState.Minimized && maximizedBeforeMinimize);
            store.Settings.Window = normal;
            store.Save();
        };
    }

    /// <summary>
    /// Applies saved bounds to a window that has not been shown yet and returns what was applied. Without saved
    /// bounds, the default size is still shrunk to fit the screen (e.g. a 1080p display at 125% scaling).
    /// </summary>
    /// <param name="window">The window, not shown yet.</param>
    /// <param name="saved">The bounds saved in the last session, or null if there are none.</param>
    /// <returns>The size and position that were applied; X and Y are null when the window is centered.</returns>
    internal static WindowPlacement Restore(Window window, WindowPlacement? saved)
    {
        var valid = saved is not null && saved.Width > 0 && saved.Height > 0 && !double.IsInfinity(saved.Width) && !double.IsInfinity(saved.Height);
        if (!valid)
        {
            saved = new WindowPlacement { Width = window.Width, Height = window.Height };
            if (!(saved.Width > 0) || !(saved.Height > 0))
            {
                return saved;
            }
        }

        var screens = (window.Screens?.All ?? []).Select(s => new ScreenArea(s.WorkingArea, s.Scaling, s.IsPrimary)).ToList();
        var (size, position) = Fit(saved!, screens, new Size(window.MinWidth, window.MinHeight));
        window.Width = size.Width;
        window.Height = size.Height;
        if (position is { } point)
        {
            window.WindowStartupLocation = WindowStartupLocation.Manual;
            window.Position = point;
        }

        if (saved!.Maximized)
        {
            window.WindowState = WindowState.Maximized;
        }

        return new WindowPlacement { Width = size.Width, Height = size.Height, X = position?.X, Y = position?.Y };
    }

    /// <summary>
    /// Chooses the size and position to restore on the current screens. The position is null (center the window)
    /// when the saved one would put the title bar off every screen, e.g. after a monitor was removed or the portable
    /// app was copied to another computer. The size is limited to the screen the window will appear on.
    /// </summary>
    /// <param name="saved">The saved bounds.</param>
    /// <param name="screens">The current screens.</param>
    /// <param name="minimum">The window's minimum size, in device-independent units.</param>
    /// <returns>
    /// The size in device-independent units, and the position in pixels or null to center the window.
    /// </returns>
    public static (Size Size, PixelPoint? Position) Fit(WindowPlacement saved, IReadOnlyList<ScreenArea> screens, Size minimum)
    {
        var width = Math.Max(saved.Width, minimum.Width);
        var height = Math.Max(saved.Height, minimum.Height);
        if (screens.Count == 0)
        {
            return (new Size(width, height), null);
        }

        ScreenArea? target = null;
        if (saved is { X: { } x, Y: { } y })
        {
            var bestOverlap = 0;
            foreach (var screen in screens)
            {
                var titleBar = new PixelRect(x, y, Math.Max(1, (int)(width * screen.Scaling)), TitleBarPixels);
                var overlap = titleBar.Intersect(screen.WorkingArea);
                if (overlap.Width >= MinVisibleWidth && overlap.Height >= MinVisibleHeight && overlap.Width > bestOverlap)
                {
                    bestOverlap = overlap.Width;
                    target = screen;
                }
            }
        }

        var area = target ?? screens.FirstOrDefault(s => s.IsPrimary, screens[0]);
        var scaling = area.Scaling > 0 ? area.Scaling : 1;
        width = Math.Min(width, area.WorkingArea.Width / scaling - FrameWidth);
        height = Math.Min(height, area.WorkingArea.Height / scaling - FrameHeight);
        if (target is null)
        {
            return (new Size(width, height), null);
        }

        // Keep the user's position, but pull the window back if it now hangs well off the right or bottom edge
        // (e.g. the screen is smaller than the one it was saved on).
        var position = new PixelPoint(saved.X!.Value, saved.Y!.Value);
        var outerWidth = (int)Math.Ceiling((width + FrameWidth) * scaling);
        var outerHeight = (int)Math.Ceiling((height + FrameHeight) * scaling);
        var wa = target.Value.WorkingArea;
        if (position.X + outerWidth - wa.Right > OverflowTolerance)
        {
            position = position.WithX(Math.Max(wa.X, wa.Right - outerWidth));
        }

        if (position.Y + outerHeight - wa.Bottom > OverflowTolerance)
        {
            position = position.WithY(Math.Max(wa.Y, wa.Bottom - outerHeight));
        }

        return (new Size(width, height), position);
    }
}
