using System.Buffers;
using System.Net;
using System.Net.Sockets;

namespace CHT;

/// <summary>One TCP connection: reads, an ordered send queue, and close-once handling.</summary>
/// <remarks>
/// <para>
/// Life of a connection: the server accepts it, runs <see cref="ChtServer.OnConnect"/> and the pipeline's handshake,
/// then starts reading. Each read goes through the <see cref="Pipeline"/> (or to <see cref="ChtServer.OnReceive"/>),
/// one at a time and in order. <see cref="Send"/> may be called from any thread. When it closes, for whatever reason
/// and however many threads notice, <see cref="ChtServer.OnDisconnect"/> runs once, on a thread of its own, after any packet
/// of this client that was being handled has finished.
/// </para>
/// <para>
/// Reads use one <see cref="SocketAsyncEventArgs"/> for the connection's whole life and sends go through one write loop,
/// so a busy connection makes no garbage per packet. docs/DESIGN.md explains each choice.
/// </para>
/// </remarks>
public class ChtConnection
{
    private readonly ChtServer? _server;
    private readonly byte[] _buffer;
    // one read operation for the life of the connection (CO2.1 v3.1.29). BeginReceive/EndReceive made new objects on
    // every read for the garbage collector to clean up; a SocketAsyncEventArgs is made once and reused
    private readonly SocketAsyncEventArgs? _receiveArgs;
    // the batches waiting to go out, in order, and the one loop that writes them (CO2.1 v3.1.92)
    private readonly OutgoingQueue _outgoing;
    private int _pendingSend, _inFlight, _closing, _raised, _reasonSet, _alive = 1;
    // the start of a packet still arriving, kept (decrypted) at the front of the receive buffer; the next read lands
    // right after it. Only touched by the read path, one read at a time
    private int _kept;
    private int _busy = 1; // 1 while OnConnect or a read is being handled. starts at 1 because the server sets us up first
    private Timer? _closeTimer;
    private long _lastReceived = Environment.TickCount64;

    // which packet worker this connection's packets run on, once it has sent one (see PacketWorkers)
    internal PacketWorkers.Seat? WorkerSeat;

    internal string? CountedIp;
    internal bool CountedTotal;
    internal int Released;
    internal bool Listed, Announced; // it's on the server's list and counted; OnConnect was called for it

    internal ChtConnection(ChtServer server, Socket socket, IPEndPoint remoteEndPoint)
        : this(server, socket, remoteEndPoint, socketReads: true)
    {
    }

    // socketReads false: a subclass reads some other way (TLS reads through its SslStream) and needs no read operation
    private protected ChtConnection(ChtServer server, Socket socket, IPEndPoint remoteEndPoint, bool socketReads)
    {
        _server = server;
        Socket = socket;
        RemoteEndPoint = remoteEndPoint;
        // on the pinned object heap: a socket read pins its buffer for as long as it waits, and an idle player's read
        // waits a long time. Pinned arrays in the normal heap are islands the garbage collector has to work around, and
        // with hundreds of players that fragments it. Comet avoids this by allocating every buffer up front for a fixed
        // connection count; the pinned heap gives the same result without reserving memory or capping connections
        _buffer = GC.AllocateArray<byte>(server.Options.ReceiveBufferSize, pinned: true);
        if (socketReads)
        {
            _receiveArgs = new SocketAsyncEventArgs(unsafeSuppressExecutionContextFlow: true); // nothing to carry between calls
            _receiveArgs.SetBuffer(_buffer, 0, _buffer.Length);
            _receiveArgs.Completed += (_, _) => ReceiveCompleted();
        }
        _outgoing = new OutgoingQueue(this);
    }

    /// <summary>
    /// For a connection with no socket here, like a player whose socket lives in another process. Override
    /// <see cref="SendRaw"/> and <see cref="Disconnect(DisconnectReason, string?)"/> to route them yourself.
    /// </summary>
    protected ChtConnection(IPEndPoint remoteEndPoint)
    {
        RemoteEndPoint = remoteEndPoint;
        _buffer = Array.Empty<byte>();
        _outgoing = new OutgoingQueue(this); // stays empty: a connection without a socket overrides SendRaw
    }

    /// <summary>The socket, or null for a connection made with the protected constructor.</summary>
    public Socket? Socket { get; }

    /// <summary>
    /// True for a connection on a TLS port (<see cref="ChtServerOptions.Certificate"/>). TLS has already encrypted and
    /// checked its bytes, so its pipeline runs no Conquer cipher (see <c>ConquerPipelines.SecureLogin</c>).
    /// </summary>
    public virtual bool Secure => false;

    /// <summary>The server that accepted this connection.</summary>
    public ChtServer? Server => _server;

    /// <summary>The client's address, read once when it was accepted (the live one throws after a reset).</summary>
    public IPEndPoint RemoteEndPoint { get; }

    /// <summary>When the connection was accepted (UTC).</summary>
    public DateTime ConnectedAt { get; } = DateTime.UtcNow;

    /// <summary>Your own object for this connection, like the player or account.</summary>
    public object? State { get; set; }

    /// <summary>True until the connection closes.</summary>
    public bool Alive => Volatile.Read(ref _alive) == 1;

    // DisconnectAfterSend was called: no new sends, and nothing the client sends counts anymore
    internal bool Closing => Volatile.Read(ref _closing) != 0;

    /// <summary>Why the connection closed, once it has.</summary>
    public DisconnectReason Reason { get; private set; }

    /// <summary>The close reason as text, for logs. Null when the other end just closed it.</summary>
    public string? CloseReason { get; private set; }

    /// <summary>The receive side (cipher, handshake, framing), or null when the server hands out raw reads.</summary>
    public PacketPipeline? Pipeline { get; set; }

    /// <summary>
    /// Held while encrypting and queueing a send, so bytes hit the wire in the order the cipher saw them. Take it too
    /// when changing the cipher's key.
    /// </summary>
    public object SendLock { get; } = new();

    /// <summary>Bytes handed to the socket that it hasn't finished sending.</summary>
    public int PendingSend => Volatile.Read(ref _pendingSend);

    /// <summary>True while a send is still with the socket.</summary>
    public bool SendInFlight => Volatile.Read(ref _inFlight) > 0;

    /// <summary>
    /// Called each time the last send in flight finishes. This can happen inside your own <see cref="Send"/> call (the
    /// socket often takes the bytes right away), so don't wait on game locks in here.
    /// </summary>
    public Action? SendDrained { get; set; }

    /// <summary>Milliseconds since the client last sent anything.</summary>
    public long MillisecondsSinceReceive => Environment.TickCount64 - Interlocked.Read(ref _lastReceived);

    #region Receive
    // the server calls this when OnConnect is done and reading can start
    internal void SetupDone()
    {
        NotBusy();
        if (Alive) StartReading();
    }

    // starts the read loop. The socket one is below; a TLS connection reads through its SslStream instead
    private protected virtual void StartReading() => BeginReceive();

    // where a subclass that reads itself puts the next read: after the part of a packet kept at the front
    private protected Memory<byte> NextReadSpace => _buffer.AsMemory(_kept);
    internal byte[] ReceiveBufferForTests => _buffer;

    private void BeginReceive()
    {
        try
        {
            // ReceiveAsync returns false when the read finished at once (data was already waiting). That one is handled
            // here in the loop: doing it from the callback would nest one read inside the next, and a client that keeps
            // the socket full would run the thread out of stack. ReceiveCompleted only runs for reads that had to wait
            var args = _receiveArgs!;
            // read in after whatever part of a packet is kept at the front
            args.SetBuffer(_kept, _buffer.Length - _kept);
            while (!Socket!.ReceiveAsync(args))
            {
                if (!HandleReceive())
                    return;
                args.SetBuffer(_kept, _buffer.Length - _kept);
            }
        }
        catch (SocketException) { Closed(DisconnectReason.Remote, null); }
        catch (ObjectDisposedException) { Closed(DisconnectReason.Remote, null); }
        catch (Exception e)
        {
            // anything escaping a socket callback would kill the process
            _server?.Options.Log.Error("ERROR IN RECEIVE FROM " + this, e);
            Disconnect(DisconnectReason.HandlerError, "server: could not read from the client");
        }
    }

    private void ReceiveCompleted()
    {
        if (HandleReceive())
            BeginReceive();
    }

    // hands the bytes of a finished read on. true when the next read should start
    private bool HandleReceive()
    {
        var server = _server;
        var args = _receiveArgs;
        if (server == null || args == null) return false;
        try
        {
            if (!Alive) return false;
            var length = args.BytesTransferred;
            if (args.SocketError != SocketError.Success || length <= 0)
            {
                // a failed read closes at once instead of hanging until some ping timeout
                Closed(DisconnectReason.Remote, null);
                return false;
            }
            return Received(length);
        }
        catch (Exception e)
        {
            // anything escaping a socket callback would kill the process
            server.Options.Log.Error("ERROR IN RECEIVE FROM " + this, e);
            Disconnect(DisconnectReason.HandlerError, "server: error handling data from the client");
        }
        return false;
    }

    // hands a finished read of length bytes (in the receive buffer, after the kept bytes) to the pipeline or OnReceive.
    // true while the connection is alive and the next read should start. Shared by the socket and the TLS read loops
    private protected bool Received(int length)
    {
        var server = _server!;
        Interlocked.Exchange(ref _lastReceived, Environment.TickCount64);
        Interlocked.Add(ref server.Counters._bytesIn, length);
        if (Closing)
        {
            _kept = 0;
            return true; // on its way out: read and throw away until the client hangs up (see FinishClose)
        }
        // the next read only starts after this one is handled, so working on _buffer in place is safe
        Interlocked.Exchange(ref _busy, 1);
        try
        {
            // look again now that we're marked busy: it could have closed (and told the host) just before that
            if (Alive)
                _kept = server.HandleRead(this, _buffer, _kept, length);
        }
        finally
        {
            NotBusy();
        }
        return Alive;
    }

    // a subclass's read loop ended or failed: Remote for a normal end, HandlerError (logged) for anything unexpected
    private protected void ReadFailed(Exception? e)
    {
        if (e == null || e is SocketException or ObjectDisposedException or IOException)
        {
            Closed(DisconnectReason.Remote, null);
            return;
        }
        _server?.Options.Log.Error("ERROR IN RECEIVE FROM " + this, e);
        Disconnect(DisconnectReason.HandlerError, "server: error handling data from the client");
    }

    private void NotBusy()
    {
        Interlocked.Exchange(ref _busy, 0);
        if (!Alive) TryRaiseClosed();
    }
    #endregion

    #region Send
    /// <summary>
    /// Encrypts (when the pipeline has a cipher) and sends one or more whole packets. The bytes are copied, so the
    /// caller can reuse its buffer. Returns false when the connection is closed or closing; never throws for that.
    /// </summary>
    /// <param name="packets">One packet, or several back to back.</param>
    /// <param name="count">How many packets are in <paramref name="packets"/> (for the counters only).</param>
    public bool Send(ReadOnlySpan<byte> packets, int count = 1)
    {
        if (packets.IsEmpty || !Alive || Closing)
            return false;
        lock (SendLock)
        {
            var copy = ArrayPool<byte>.Shared.Rent(packets.Length);
            packets.CopyTo(copy);
            // CFB is a stream cipher: one batch encrypts to the same bytes as one packet at a time
            Pipeline?.Cipher?.Encrypt(copy.AsSpan(0, packets.Length));
            return SendRaw(copy, packets.Length, count, pooled: true);
        }
    }

    /// <summary>
    /// Queues bytes exactly as given (already encrypted, or a plain protocol). With <paramref name="pooled"/> the array
    /// came from <see cref="ArrayPool{T}.Shared"/> and goes back there once sent, so don't touch it afterwards.
    /// If you encrypt yourself, do it and call this inside <see cref="SendLock"/>.
    /// </summary>
    public virtual bool SendRaw(byte[] buffer, int length, int packets, bool pooled)
    {
        var server = _server;
        if (!Alive || Closing || server == null)
        {
            if (pooled) ArrayPool<byte>.Shared.Return(buffer);
            return false;
        }
        Interlocked.Increment(ref _inFlight); // before the write starts: it can finish before Add returns
        if (Closing)
        {
            // DisconnectAfterSend got in between. either it saw us in flight and left the closing to us, or we see it here
            if (pooled) ArrayPool<byte>.Shared.Return(buffer);
            if (Interlocked.Decrement(ref _inFlight) == 0) FinishClose();
            return false;
        }
        if (Interlocked.Add(ref _pendingSend, length) > server.Options.MaxPendingSendBytes)
        {
            Interlocked.Add(ref _pendingSend, -length);
            if (pooled) ArrayPool<byte>.Shared.Return(buffer);
            Interlocked.Decrement(ref _inFlight);
            Disconnect(DisconnectReason.SendOverflow,
                "server: the client stopped reading (" + PendingSend / 1024 + " KB waiting to be sent to it)");
            return false;
        }
        Interlocked.Add(ref server.Counters._bytesOut, length);
        Interlocked.Add(ref server.Counters._packetsOut, packets);
        _outgoing.Add(buffer, length, pooled);
        return true;
    }

    /// <summary>
    /// Writes some or all of <paramref name="data"/> to the connection and returns how many bytes were taken. Only the
    /// connection's send loop calls it, one call at a time, and sends whatever is left in the next call. Override it to
    /// write somewhere else (CHT's TLS connections do), or in a test to make the socket take only part of the bytes,
    /// which a real loopback socket hardly ever does.
    /// </summary>
    protected internal virtual ValueTask<int> SendCore(ReadOnlyMemory<byte> data) =>
        Socket!.SendAsync(data, SocketFlags.None, CancellationToken.None);

    // the socket took some bytes of a batch
    internal void Sent(int bytes) => Interlocked.Add(ref _pendingSend, -bytes);

    // a write failed: Remote for a reset or closed socket, HandlerError for anything unexpected
    internal void SendFailed(Exception? e)
    {
        if (e == null || e is SocketException or ObjectDisposedException or IOException)
        {
            Closed(DisconnectReason.Remote, null);
            return;
        }
        _server?.Options.Log.Error("ERROR IN SEND TO " + this, e);
        Closed(DisconnectReason.HandlerError, "server: send failed");
    }

    // a batch is over, sent or not: give back what it held, and when nothing is left in flight say so
    internal void BatchDone(byte[] data, int length, int sent, bool pooled)
    {
        var left = length - sent;
        if (left > 0) Interlocked.Add(ref _pendingSend, -left); // what wasn't sent stops counting as waiting
        if (pooled) ArrayPool<byte>.Shared.Return(data);
        if (Interlocked.Decrement(ref _inFlight) != 0)
            return;
        var drained = SendDrained;
        if (drained != null)
        {
            try { drained(); }
            catch (Exception e) { _server?.Options.Log.Error("ERROR AFTER SEND TO " + this, e); }
        }
        if (Closing)
            FinishClose();
    }
    #endregion

    #region Close
    /// <summary>Closes the connection now. Anything still queued is dropped.</summary>
    public void Disconnect() => Disconnect(DisconnectReason.Host, null);

    /// <summary>Closes the connection now, with a reason for the logs.</summary>
    public virtual void Disconnect(DisconnectReason reason, string? why)
    {
        // claim the reason before closing the socket: a pending read or send fails as soon as it closes and
        // would otherwise get in first with "remote"
        SetReason(reason, why);
        try { Socket?.Shutdown(SocketShutdown.Both); } catch (Exception) { }
        try { Socket?.Close(); } catch (Exception) { }
        Closed(reason, why);
    }

    /// <summary>
    /// Stops taking new sends, lets everything already queued go out, then closes. Use it to send a last packet (a
    /// kick message, a server-full answer) and hang up. Anything the client sends from here on is ignored. If the client
    /// won't take the bytes within <see cref="ChtServerOptions.FlushTimeout"/> it is closed anyway.
    /// </summary>
    public void DisconnectAfterSend(string? why = null) => DisconnectAfterSend(DisconnectReason.Host, why);

    /// <summary>As <see cref="DisconnectAfterSend(string?)"/>, with a reason.</summary>
    public void DisconnectAfterSend(DisconnectReason reason, string? why)
    {
        if (!Alive || Interlocked.Exchange(ref _closing, 1) != 0)
            return;
        SetReason(reason, why);
        Volatile.Write(ref _closeTimer, new Timer(_ => Disconnect(reason, why), null, Timeout.Infinite, Timeout.Infinite));
        CloseWithin(_server?.Options.FlushTimeout ?? TimeSpan.FromSeconds(5));
        if (!Alive)
            _closeTimer!.Dispose(); // it closed while we were making the timer
        if (!SendInFlight)
            FinishClose();
    }

    // every byte is with the kernel now, so say goodbye (FIN) but keep reading until the client hangs up too. closing with
    // unread data sends a reset instead, and Windows can then throw away the last packet before the client reads it
    private void FinishClose()
    {
        if (Socket == null)
        {
            Closed(Reason, CloseReason);
            return;
        }
        try { Socket.Shutdown(SocketShutdown.Send); }
        catch (Exception)
        {
            Closed(Reason, CloseReason);
            return;
        }
        CloseWithin(_server?.Options.CloseTimeout ?? TimeSpan.FromSeconds(2));
    }

    private void CloseWithin(TimeSpan time)
    {
        try { Volatile.Read(ref _closeTimer)?.Change(time, Timeout.InfiniteTimeSpan); }
        catch (ObjectDisposedException) { } // closed already
    }

    // runs once however many threads notice the dead socket
    private void Closed(DisconnectReason reason, string? why)
    {
        if (Interlocked.Exchange(ref _alive, 0) == 0)
            return;
        SetReason(reason, why);
        Volatile.Read(ref _closeTimer)?.Dispose();
        try { Socket?.Close(); } catch (Exception) { }
        TryRaiseClosed();
    }

    // first reason wins
    private void SetReason(DisconnectReason reason, string? why)
    {
        if (Interlocked.Exchange(ref _reasonSet, 1) != 0) return;
        Reason = reason;
        CloseReason = why;
    }

    // the disconnect event waits until a read that's being handled right now is done, so the host never
    // cleans up a player while one of its packets is still running
    private void TryRaiseClosed()
    {
        if (Volatile.Read(ref _busy) != 0)
            return; // whoever is busy with it raises it when they're done
        if (Interlocked.Exchange(ref _raised, 1) != 0)
            return;
        // a read still waiting on the socket finishes (and fails) first: SocketAsyncEventArgs puts off its own
        // clean-up until then
        _receiveArgs?.Dispose();
        _server?.ConnectionClosed(this);
    }

    #endregion

    /// <inheritdoc />
    public override string ToString() => RemoteEndPoint.ToString();
}
