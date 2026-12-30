using System.Buffers;
using System.Diagnostics;

namespace CHT;

/// <summary>
/// Optional: runs packets on a few worker threads instead of the network threads, each client's packets in the order
/// they arrived and never two of one client's at once. Use it when your handlers aren't safe to run on many threads.
/// </summary>
/// <remarks>
/// <para>
/// Each connection is given to the worker with the fewest connections when it sends its first packet, and stays there,
/// so its packets keep their order. Different workers run at the same time. Idea from the packet processor in
/// Spirited's Comet; this one adds the parts a live server needs:
/// </para>
/// <list type="bullet">
/// <item><description><b>A cap per client</b> (<see cref="MaxQueuedPerConnection"/>, CO2.1's figure is 1,000). A client
/// that floods packets is dropped instead of filling the server's memory and pushing everyone else's packets back.</description></item>
/// <item><description><b>A clean goodbye.</b> <see cref="Finish"/> drops what the client still had waiting and runs your
/// logout on the client's own worker, after the packet it may be running now. So a logout never runs at the same time
/// as one of that player's packets (CO2.1 v2.12).</description></item>
/// <item><description><b>No garbage per packet.</b> Copies go into pooled arrays and the queue holds structs.</description></item>
/// <item><description><b>Slow packets are logged</b> (<see cref="SlowPacket"/>), because every client on that worker waits
/// for them (CO2.1 Rev 95).</description></item>
/// <item><description><b>A handler that throws</b> is logged; the worker carries on.</description></item>
/// </list>
/// <code>
/// var workers = new PacketWorkers(Handlers.Handle, game.Options.Log);
/// game.OnPacket = workers.Enqueue;
/// game.OnDisconnect = c => workers.Finish(c, Logout);
/// </code>
/// </remarks>
public sealed class PacketWorkers : IDisposable
{
    private readonly PacketHandler _handler;
    private readonly IChtLog _log;
    private readonly Worker[] _workers;
    private volatile bool _stopping;

    /// <summary>Starts the workers.</summary>
    /// <param name="handler">Runs each packet. The bytes are only valid during the call.</param>
    /// <param name="log">Where errors and slow packets are logged (null: the console).</param>
    /// <param name="workers">How many worker threads (default: one per processor).</param>
    /// <param name="maxQueuedPerConnection">Packets one client may have waiting before it is dropped. 0 = no cap.</param>
    public PacketWorkers(PacketHandler handler, IChtLog? log = null, int workers = 0, int maxQueuedPerConnection = 1000)
    {
        ArgumentNullException.ThrowIfNull(handler);
        if (workers < 0) throw new ArgumentOutOfRangeException(nameof(workers));
        if (maxQueuedPerConnection < 0) throw new ArgumentOutOfRangeException(nameof(maxQueuedPerConnection));
        _handler = handler;
        _log = log ?? ConsoleChtLog.Instance;
        MaxQueuedPerConnection = maxQueuedPerConnection;
        _workers = new Worker[workers == 0 ? Environment.ProcessorCount : workers];
        for (var i = 0; i < _workers.Length; i++)
            _workers[i] = new Worker(this, i);
    }

    /// <summary>Packets one client may have waiting before it is dropped. 0 = no cap.</summary>
    public int MaxQueuedPerConnection { get; }

    /// <summary>A packet that takes this long or longer is logged (at most once every 30 s per worker). Zero = off.</summary>
    public TimeSpan SlowPacket { get; init; } = TimeSpan.FromMilliseconds(50);

    /// <summary>How many worker threads there are.</summary>
    public int Count => _workers.Length;

    /// <summary>Packets waiting on all workers, for health logs.</summary>
    public int Queued
    {
        get
        {
            var n = 0;
            foreach (var w in _workers) n += w.Waiting;
            return n;
        }
    }

    /// <summary>
    /// Copies the packet and queues it on the client's worker. Matches <see cref="PacketHandler"/>, so you can set
    /// <c>server.OnPacket = workers.Enqueue</c>. Packets of a client that <see cref="Finish"/> was called for are dropped.
    /// </summary>
    public void Enqueue(ChtConnection connection, ReadOnlySpan<byte> packet)
    {
        if (_stopping) return;
        var seat = SeatOf(connection);
        if (seat.Finished) return;
        if (MaxQueuedPerConnection > 0 && Interlocked.Increment(ref seat.Queued) > MaxQueuedPerConnection)
        {
            Interlocked.Decrement(ref seat.Queued);
            connection.Disconnect(DisconnectReason.QueueOverflow,
                "server: more than " + MaxQueuedPerConnection + " packets from the client waiting to be handled");
            return;
        }
        var copy = ArrayPool<byte>.Shared.Rent(packet.Length);
        packet.CopyTo(copy);
        _workers[seat.Worker].Add(new Item(connection, copy, packet.Length, null));
    }

    /// <summary>
    /// The client is done (call it from <see cref="ChtServer.OnDisconnect"/>). Packets it still had waiting are dropped,
    /// and <paramref name="last"/> runs on the client's worker once the packet it may be running now has finished, so
    /// your logout never overlaps one of its packets. Without a worker yet (it never sent a packet), or once the
    /// client's worker has ended after <see cref="Stop"/>, <paramref name="last"/> runs right here.
    /// </summary>
    public void Finish(ChtConnection connection, Action<ChtConnection>? last = null)
    {
        var seat = Volatile.Read(ref connection.WorkerSeat);
        if (seat == null)
        {
            Run(last, connection);
            return;
        }
        if (seat.Finished) return;
        seat.Finished = true; // from here on its packets are dropped, queued ones included
        _workers[seat.Worker].Add(new Item(connection, null, 0, last ?? NoOp));
    }

    /// <summary>
    /// Stops taking packets, lets every worker finish what it has (logouts included) and ends the threads. Returns true
    /// when they finished within <paramref name="timeout"/>.
    /// </summary>
    public bool Stop(TimeSpan timeout)
    {
        _stopping = true;
        foreach (var w in _workers) w.Close();
        var until = Stopwatch.GetTimestamp() + (long)(timeout.TotalSeconds * Stopwatch.Frequency);
        var all = true;
        foreach (var w in _workers)
        {
            var left = TimeSpan.FromSeconds(Math.Max(0, until - Stopwatch.GetTimestamp()) / (double)Stopwatch.Frequency);
            all &= w.WaitEnd(left);
        }
        return all;
    }

    /// <summary>Stops, giving the workers 5 seconds to finish.</summary>
    public void Dispose() => Stop(TimeSpan.FromSeconds(5));

    private static readonly Action<ChtConnection> NoOp = _ => { };

    // gives a connection a worker the first time it sends a packet: the one with the fewest connections
    private Seat SeatOf(ChtConnection connection)
    {
        var seat = Volatile.Read(ref connection.WorkerSeat);
        if (seat != null) return seat;
        var best = 0;
        for (var i = 1; i < _workers.Length; i++)
            if (_workers[i].Connections < _workers[best].Connections) best = i;
        seat = new Seat(best);
        var won = Interlocked.CompareExchange(ref connection.WorkerSeat, seat, null);
        if (won != null) return won; // only one thread reads a connection, but don't count it twice if two ever did
        _workers[best].Attach();
        return seat;
    }

    private void Run(Action<ChtConnection>? action, ChtConnection connection)
    {
        if (action == null) return;
        try { action(connection); }
        catch (Exception e) { _log.Error("ERROR FINISHING " + connection, e); }
    }

    /// <summary>Which worker a connection belongs to, and its count of waiting packets.</summary>
    internal sealed class Seat(int worker)
    {
        public readonly int Worker = worker;
        public int Queued;
        public volatile bool Finished;
    }

    // a packet (Data set) or a goodbye (Last set)
    private readonly record struct Item(ChtConnection Connection, byte[]? Data, int Length, Action<ChtConnection>? Last);

    private sealed class Worker
    {
        private readonly PacketWorkers _owner;
        private readonly int _index;
        private readonly Queue<Item> _queue = new();
        private readonly Thread _thread;
        private bool _closed, _ended; // under the queue's lock
        private int _connections;
        private long _lastSlowLog;

        public Worker(PacketWorkers owner, int index)
        {
            _owner = owner;
            _index = index;
            _thread = new Thread(Loop) { IsBackground = true, Name = "CHT packet worker " + index };
            _thread.Start();
        }

        public int Connections => Volatile.Read(ref _connections);

        public int Waiting { get { lock (_queue) return _queue.Count; } }

        public void Attach() => Interlocked.Increment(ref _connections);

        public void Detach() => Interlocked.Decrement(ref _connections);

        public void Add(Item item)
        {
            lock (_queue)
            {
                // while a stopped worker is still finishing its queue a goodbye goes in line like always: run here, it
                // could overlap the packet the worker is busy with. Packets are dropped from the moment it's stopped
                if (item.Data == null ? !_ended : !_closed)
                {
                    _queue.Enqueue(item);
                    if (_queue.Count == 1) Monitor.Pulse(_queue);
                    return;
                }
            }
            if (item.Data != null)
            {
                ArrayPool<byte>.Shared.Return(item.Data);
                return;
            }
            // the worker's thread is gone, so nothing of this client can be running: say goodbye here
            Detach();
            _owner.Run(item.Last, item.Connection);
        }

        public void Close()
        {
            lock (_queue)
            {
                _closed = true;
                Monitor.Pulse(_queue);
            }
        }

        public bool WaitEnd(TimeSpan timeout) => _thread.Join(timeout);

        private void Loop()
        {
            while (true)
            {
                Item item;
                lock (_queue)
                {
                    while (_queue.Count == 0)
                    {
                        if (_closed) // closed and empty: done
                        {
                            _ended = true;
                            return;
                        }
                        Monitor.Wait(_queue);
                    }
                    item = _queue.Dequeue();
                }
                if (item.Data == null)
                {
                    Detach();
                    _owner.Run(item.Last, item.Connection);
                    continue;
                }
                var seat = item.Connection.WorkerSeat!;
                Interlocked.Decrement(ref seat.Queued);
                try
                {
                    // a client that was kicked while these waited: what it sent doesn't count anymore, the same as
                    // without workers (PacketPipeline stops at the kick too)
                    if (!seat.Finished && item.Connection.Alive && !item.Connection.Closing)
                        Handle(item);
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(item.Data);
                }
            }
        }

        private void Handle(Item item)
        {
            var started = Stopwatch.GetTimestamp();
            try
            {
                _owner._handler(item.Connection, item.Data.AsSpan(0, item.Length));
            }
            catch (Exception e)
            {
                _owner._log.Error("ERROR HANDLING A PACKET FROM " + item.Connection, e);
            }
            var slow = _owner.SlowPacket;
            if (slow <= TimeSpan.Zero) return;
            var took = Stopwatch.GetElapsedTime(started);
            if (took < slow) return;
            var now = Environment.TickCount64;
            if (now - _lastSlowLog < 30_000) return;
            _lastSlowLog = now;
            _owner._log.Event(string.Format("Packet worker {0}: a packet of {1} bytes from {2} took {3:0} ms; every client on this worker waited for it.",
                _index, item.Length, item.Connection, took.TotalMilliseconds));
        }
    }
}
