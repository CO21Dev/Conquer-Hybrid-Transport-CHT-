namespace CHT;

/// <summary>
/// Runs <see cref="ChtServer.OnDisconnect"/> on a few threads of its own, so saving players never holds up the network.
/// </summary>
/// <remarks>
/// <para>
/// Most servers save the player to the database in OnDisconnect, and the thread waits while the database works. On the
/// .NET thread pool that's a problem: reads and new connections run there too. When a whole crowd drops at once (a
/// router restarts, a map server goes down) the saves take every pool thread, and the players still online freeze until
/// they're done. In a test with 300 players dropping and 50 ms per save, everyone else waited over 2 seconds.
/// </para>
/// <para>
/// Threads are started when there's something to do, up to <see cref="Most"/>, and end again after a quiet while, so a
/// server where people log out one by one keeps at most one around.
/// </para>
/// </remarks>
internal sealed class DisconnectThreads(string name, Action<ChtConnection> run)
{
    /// <summary>How many OnDisconnect calls run at the same time. More than this would mostly queue at the database.</summary>
    internal const int Most = 8;
    private const int QuietMs = 10_000;

    private readonly Queue<ChtConnection> _waiting = new();
    private int _threads, _idle; // under the queue's lock

    /// <summary>Hands a closed connection over and returns at once.</summary>
    public void Add(ChtConnection connection)
    {
        lock (_waiting)
        {
            _waiting.Enqueue(connection);
            if (_waiting.Count <= _idle)
            {
                Monitor.Pulse(_waiting); // somebody is free
                return;
            }
            if (_threads == Most) return; // the first one that's done takes it
            _threads++;
        }
        new Thread(Loop) { IsBackground = true, Name = "CHT disconnects " + name }.Start();
    }

    private void Loop()
    {
        while (true)
        {
            ChtConnection connection;
            lock (_waiting)
            {
                while (_waiting.Count == 0)
                {
                    _idle++;
                    var called = Monitor.Wait(_waiting, QuietMs);
                    _idle--;
                    // look at the queue again before leaving: one can come in just as the wait runs out
                    if (called || _waiting.Count > 0) continue;
                    _threads--;
                    return;
                }
                connection = _waiting.Dequeue();
            }
            run(connection); // catches and logs whatever the host throws
        }
    }
}
