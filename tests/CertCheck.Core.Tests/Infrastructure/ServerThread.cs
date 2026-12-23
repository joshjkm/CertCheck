namespace CertCheck.Core.Tests.Infrastructure;

/// <summary>Starts the threads that test servers run their loops and connections on.</summary>
/// <remarks>
/// Test servers run on threads of their own, not the thread pool. Their loops and connections wait for as long as a
/// connection lasts, and the scanner under test blocks pool threads in the same way; with tests running in parallel,
/// those waits can hold every pool thread (a mail check waits its full timeout on six servers at once), and a server's
/// work queued behind them could wait a second for a thread: longer than the 500 ms some tests give a server to answer.
/// To stop one, stop its listener or dispose its socket: that ends a blocking accept or read at once.
/// </remarks>
public static class ServerThread
{
    /// <summary>
    /// Runs <paramref name="work"/> on a new background thread. An exception it throws ends only that work, which a test
    /// sees as a server that stopped answering, as with a task; on a thread of its own it would end the whole test run.
    /// </summary>
    /// <param name="name">The thread's name, shown in a debugger.</param>
    /// <param name="work">What the thread does.</param>
    /// <returns>The started thread.</returns>
    public static Thread Start(string name, Action work)
    {
        var thread = new Thread(() =>
        {
            try
            {
                work();
            }
            catch (Exception)
            {
                // The loop or connection ends; the client sees no answer or a closed connection.
            }
        })
        {
            IsBackground = true,
            Name = name,
        };
        thread.Start();
        return thread;
    }
}
