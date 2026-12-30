using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace CHT;

/// <summary>
/// A listening port. Accepts clients (through the <see cref="Guard"/>), hands out their reads and tells you when they
/// connect and disconnect. One per port: login, game and so on.
/// </summary>
/// <remarks>
/// Accepting reuses one operation per listening socket and takes a waiting crowd in a loop; each new client is set up on
/// the thread pool so a key exchange never holds up the next accept. Every <see cref="ChtServerOptions.ListenCheckSeconds"/>
/// the server connects to its own port to prove it still accepts, and reopens it if not. With
/// <see cref="ChtServerOptions.Certificate"/> set it is a TLS port. docs/DESIGN.md explains each choice.
/// </remarks>
public sealed class ChtServer : IDisposable
{
    private const int ProbeConnectMs = 5000, ProbeAcceptMs = 10000;

    private volatile Socket? _socket;
    private volatile bool _stopped = true;
    private readonly object _listenLock = new();
    private readonly ConcurrentDictionary<ChtConnection, byte> _connections = new();
    private readonly ConcurrentDictionary<int, byte> _probePorts = new();
    private Timer? _idleTimer, _listenTimer, _retryTimer;
    private int _checkingIdle, _checkingListen, _listenFailures;
    private int _disconnecting; // OnDisconnect calls that are queued or running
    private readonly DisconnectThreads _disconnects;
    private readonly SslServerAuthenticationOptions? _tlsOptions; // set on a TLS port
    private long _lastAcceptTicks = DateTime.UtcNow.Ticks;

    /// <summary>Creates a server. Nothing listens until <see cref="Start"/>.</summary>
    public ChtServer(ChtServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        Options = options;
        Guard = new ConnectionGuard(options);
        _disconnects = new DisconnectThreads(options.Name, RaiseDisconnect);
        if (options.Certificate != null)
            _tlsOptions = MakeTlsOptions(options.Certificate);
    }

    /// <summary>The settings this server was made with.</summary>
    public ChtServerOptions Options { get; }

    /// <summary>The connection limits, blocks and trusted addresses.</summary>
    public ConnectionGuard Guard { get; }

    /// <summary>Running totals.</summary>
    public ChtCounters Counters { get; } = new();

    /// <summary>The port actually bound (useful when the options asked for port 0).</summary>
    public int Port { get; private set; }

    /// <summary>True while the port is accepting connections.</summary>
    public bool Listening => !_stopped && _socket != null;

    /// <summary>
    /// True closes every new connection the moment it is accepted; connections already open are not touched. For retiring
    /// a plain port once every client uses the TLS one (CO2.1's OLD_LOGIN=0), without closing the port itself.
    /// </summary>
    public bool RefuseNew { get => _refuseNew; set => _refuseNew = value; }
    private volatile bool _refuseNew;

    /// <summary>Open connections.</summary>
    public ICollection<ChtConnection> Connections => _connections.Keys;

    /// <summary>
    /// Called for each new connection, before its first read. Set up your session here. A throw closes just this
    /// connection.
    /// </summary>
    public Action<ChtConnection>? OnConnect { get; set; }

    /// <summary>
    /// Makes the receive pipeline (cipher, handshake, framer) for a new connection. With it set, whole decrypted packets
    /// go to <see cref="OnPacket"/>. Leave it null to get raw reads through <see cref="OnReceive"/> instead.
    /// </summary>
    public Func<ChtConnection, PacketPipeline>? PipelineFactory { get; set; }

    /// <summary>Called with each whole packet when <see cref="PipelineFactory"/> is set. Runs on a network thread.</summary>
    public PacketHandler? OnPacket { get; set; }

    /// <summary>
    /// Called with each raw read when there's no pipeline: the connection's own buffer, valid only during the call.
    /// You handle the cipher and framing yourself (this is how CO2.1's GameServer.OnReceive works).
    /// </summary>
    public Action<ChtConnection, byte[], int>? OnReceive { get; set; }

    /// <summary>
    /// Called once for each connection that got to <see cref="OnConnect"/>, when it closes and after any packet of it that
    /// was being handled has finished. Runs on one of up to 8 threads kept for this, never inside your Send or Disconnect
    /// call, so waiting on the database here doesn't slow down anyone else. <see cref="ChtConnection.Reason"/> says why.
    /// </summary>
    public Action<ChtConnection>? OnDisconnect { get; set; }

    #region Start and stop
    /// <summary>Opens the port and starts accepting. Calling it again after <see cref="Stop"/> opens it again.</summary>
    public void Start() => Open(accept: true);

    // accept false opens the port without accepting yet, so a test can line clients up in the backlog first
    internal void Open(bool accept)
    {
        lock (_listenLock)
        {
            if (!_stopped && _socket != null)
                return;
            OpenSocket(); // throws if the port can't be opened, so the caller knows
            _stopped = false;
            _idleTimer ??= new Timer(_ => CheckIdle(), null, 5000, 5000);
            if (Options.ListenCheckSeconds > 0)
                _listenTimer ??= new Timer(_ => CheckListening(), null, Options.ListenCheckSeconds * 1000, Options.ListenCheckSeconds * 1000);
            if (accept)
                BeginAccept();
        }
    }

    // for tests: starts accepting on a port opened with Open(accept: false)
    internal void StartAcceptingNow()
    {
        lock (_listenLock)
            BeginAccept();
    }

    /// <summary>Stops accepting new connections. Players already connected stay connected.</summary>
    public void Stop()
    {
        lock (_listenLock)
        {
            _stopped = true;
            var socket = _socket;
            _socket = null;
            try { socket?.Close(); } catch (Exception) { }
        }
    }

    /// <summary>
    /// Stops accepting, asks every connection to flush and close, and gives them up to <paramref name="timeout"/> before
    /// cutting them off. Then waits for every <see cref="OnDisconnect"/> to finish, so players are saved when this returns
    /// (at most <see cref="ChtServerOptions.ShutdownSaveTimeout"/>). Returns true when all of that got done.
    /// </summary>
    /// <remarks>
    /// Don't call it from a packet or disconnect handler, or while holding a lock OnDisconnect needs: it would be waiting
    /// for itself.
    /// </remarks>
    public bool Shutdown(TimeSpan timeout)
    {
        Stop();
        foreach (var c in _connections.Keys)
            c.DisconnectAfterSend(DisconnectReason.Shutdown, "server: shutting down");
        var inTime = WaitUntil(() => _connections.IsEmpty, timeout);
        foreach (var c in _connections.Keys)
            c.Disconnect(DisconnectReason.Shutdown, "server: shutting down");
        if (WaitUntil(() => _connections.IsEmpty && Volatile.Read(ref _disconnecting) == 0, Options.ShutdownSaveTimeout))
            return inTime;
        Options.Log.Event(Options.Name + ": shut down with " + (_connections.Count + Volatile.Read(ref _disconnecting)) + " OnDisconnect calls not finished.");
        return false;
    }

    private static bool WaitUntil(Func<bool> done, TimeSpan timeout)
    {
        var until = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (!done())
        {
            if (Environment.TickCount64 >= until) return false;
            Thread.Sleep(10);
        }
        return true;
    }

    /// <summary>Shuts down (5 second flush) and frees the timers.</summary>
    public void Dispose()
    {
        Shutdown(TimeSpan.FromSeconds(5));
        _idleTimer?.Dispose();
        _listenTimer?.Dispose();
        _retryTimer?.Dispose();
        Guard.Dispose();
    }

    private void OpenSocket()
    {
        var socket = new Socket(Options.EndPoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            // no ReuseAddress: on Windows it would let another program grab the same port
            if (OperatingSystem.IsWindows())
                socket.ExclusiveAddressUse = true;
            socket.NoDelay = Options.NoDelay; // accepted sockets inherit it
            // after the first start keep the port we got, so Stop/Start or a reopen doesn't move to a new one
            socket.Bind(Port == 0 ? Options.EndPoint : new IPEndPoint(Options.EndPoint.Address, Port));
            socket.Listen(Options.Backlog);
        }
        catch (Exception)
        {
            try { socket.Close(); } catch (Exception) { }
            throw;
        }
        Port = ((IPEndPoint)socket.LocalEndPoint!).Port;
        _socket = socket;
    }

    // closes the listening socket and opens a fresh one. connected players don't use it so they're not touched
    private void Reopen(string why)
    {
        lock (_listenLock)
        {
            if (_stopped) return;
            var old = _socket;
            _socket = null; // so the old socket's last callback knows it isn't current
            try { old?.Close(); } catch (Exception) { }
            try
            {
                OpenSocket();
            }
            catch (Exception e)
            {
                Options.Log.Error(Options.Name + ": port " + Port + " could not be reopened (trying again later)", e);
                return;
            }
            BeginAccept();
        }
        Options.Log.Event(Options.Name + ": listening port " + Port + " reopened (" + why + ").");
    }
    #endregion

    #region Accept
    // on a pool thread because the callers hold _listenLock, and with a crowd waiting the loop can take a while
    private void BeginAccept() => ThreadPool.UnsafeQueueUserWorkItem(_ => StartAccepting(), null);

    // one accept operation (SocketAsyncEventArgs) is made per listening socket and reused for every client it accepts
    // (CO2.1 v3.1.29). The listener is captured so a callback from an old socket never touches a new one
    private void StartAccepting()
    {
        var listener = _socket;
        if (listener == null || _stopped) return;
        var args = new SocketAsyncEventArgs(unsafeSuppressExecutionContextFlow: true);
        args.Completed += (_, done) =>
        {
            if (TakeAccepted(listener, done))
                AcceptLoop(listener, done);
        };
        AcceptLoop(listener, args);
    }

    // accepts until nobody is waiting; the Completed event above carries on when the next client arrives. A client that
    // was already waiting is taken here in the loop, not in a call nested inside the last one: with hundreds of players
    // reconnecting after a restart, nesting set the first one up last and could overflow the stack. CO2.1 measured
    // 1,000 waiting connections at 679 ms and 3,003 nested calls before this, 32 ms and 6 after
    private void AcceptLoop(Socket listener, SocketAsyncEventArgs args)
    {
        try
        {
            while (!listener.AcceptAsync(args))
            {
                if (!TakeAccepted(listener, args))
                    return;
            }
        }
        catch (ObjectDisposedException)
        {
            // stopped or reopened while we were busy: nothing to do. closed by anything else: open it again
            args.Dispose();
            if (CanAccept(listener)) ThreadPool.QueueUserWorkItem(_ => Reopen("the listening socket was closed"));
        }
        catch (Exception e)
        {
            args.Dispose();
            AcceptFailed(listener, e);
        }
    }

    // for tests: makes the connection object, so a test can make its socket take only part of each send
    internal Func<Socket, IPEndPoint, ChtConnection>? NewConnection { get; set; }

    private bool CanAccept(Socket listener) => !_stopped && listener == _socket;

    // finishes one accept. true when the next one should start with the same args; otherwise they are disposed
    private bool TakeAccepted(Socket listener, SocketAsyncEventArgs args)
    {
        var socket = args.AcceptSocket;
        var error = args.SocketError;
        args.AcceptSocket = null; // or the next accept would try to reuse it
        if (error == SocketError.Success && socket != null)
        {
            Interlocked.Exchange(ref _lastAcceptTicks, DateTime.UtcNow.Ticks);
            // set it up on another thread and go straight back for the next one (a key exchange takes a moment and a
            // crowd coming back after a restart shouldn't queue behind it)
            ThreadPool.UnsafeQueueUserWorkItem(SetUp, socket, false);
        }
        else if (socket != null)
        {
            try { socket.Close(); } catch (Exception) { }
        }

        if (!CanAccept(listener))
        {
            args.Dispose(); // Stop() or a reopen: a new listener has its own accept waiting
            return false;
        }
        // a reset or abort is normal: the client gave up before we picked it up
        if (error is SocketError.Success or SocketError.ConnectionReset or SocketError.ConnectionAborted)
            return true;
        args.Dispose();
        if (error is SocketError.OperationAborted or SocketError.Interrupted or SocketError.NotSocket)
            ThreadPool.QueueUserWorkItem(_ => Reopen("the listening socket was closed"));
        else
            // anything else (out of sockets or memory) would fail again at once: wait a second instead of spinning on it
            AcceptFailed(listener, new SocketException((int)error));
        return false;
    }

    private void AcceptFailed(Socket listener, Exception e)
    {
        if (!CanAccept(listener)) return;
        Options.Log.Error(Options.Name + ": could not wait for new connections (trying again in 1 s)", e);
        var timer = new Timer(_ => { if (CanAccept(listener)) StartAccepting(); }, null, 1000, Timeout.Infinite);
        Interlocked.Exchange(ref _retryTimer, timer)?.Dispose(); // kept in a field: an unreferenced timer can be collected
    }

    private void SetUp(Socket socket)
    {
        // read the address once. after a reset RemoteEndPoint throws, so every later check uses this copy
        IPEndPoint? remote;
        try { remote = socket.RemoteEndPoint as IPEndPoint; }
        catch (Exception) { remote = null; }
        if (remote == null || _stopped || IsProbe(remote))
        {
            try { socket.Close(); } catch (Exception) { }
            return;
        }

        ChtConnection? connection = null;
        string? countedIp = null;
        var countedTotal = false;
        try
        {
            if (_refuseNew || !Guard.TryAdmit(remote, out countedIp, out countedTotal))
            {
                Interlocked.Increment(ref Counters._refused);
                socket.Close();
                return;
            }
            socket.NoDelay = Options.NoDelay;
            socket.ReceiveBufferSize = Options.ReceiveBufferSize;
            if (Options.Certificate != null)
            {
                _ = SetUpSecure(socket, remote, countedIp, countedTotal); // owns the socket and the counts from here
                return;
            }
            connection = NewConnection?.Invoke(socket, remote) ?? new ChtConnection(this, socket, remote);
            Admit(connection, countedIp, countedTotal);
        }
        catch (Exception e)
        {
            if (e is not SocketException and not ObjectDisposedException)
                Options.Log.Error("ERROR ACCEPTING CONNECTION ON " + Options.Name, e);
            if (connection != null)
            {
                connection.Disconnect(DisconnectReason.HandlerError, "server: the connection could not be set up");
                connection.SetupDone();
            }
            else
                Guard.Release(countedIp, countedTotal);
            try { socket.Close(); } catch (Exception) { }
        }
    }
    // the part of setting up that is the same for plain and TLS connections. Throws are handled by the caller
    private void Admit(ChtConnection connection, string? countedIp, bool countedTotal)
    {
        connection.CountedIp = countedIp;
        connection.CountedTotal = countedTotal;
        if (PipelineFactory != null)
        {
            var pipeline = PipelineFactory(connection);
            // the start of an unfinished packet waits in the receive buffer, so the biggest packet has to fit in it
            if (pipeline.MaxPacketSize > Options.ReceiveBufferSize)
                throw new InvalidOperationException("The pipeline allows packets of " + pipeline.MaxPacketSize +
                    " bytes but ReceiveBufferSize is " + Options.ReceiveBufferSize + ". Make ReceiveBufferSize at least as big.");
            connection.Pipeline = pipeline;
        }
        _connections.TryAdd(connection, 0);
        connection.Listed = true;
        Interlocked.Increment(ref Counters._connections);
        Interlocked.Increment(ref Counters._accepted);
        if (_stopped)
        {
            // Stop or Shutdown was called while we were busy with the key exchange. Shutdown closes everyone on the list, so
            // either it sees this one there or we see here that it's stopping: nobody slips in after it
            connection.Disconnect(DisconnectReason.Shutdown, "server: shutting down");
            connection.SetupDone();
            return;
        }
        connection.Announced = true;
        OnConnect?.Invoke(connection);
        connection.Pipeline?.Handshake?.Start(connection);
        connection.SetupDone();
    }

    // made once and used for every handshake. Given just the certificate, .NET works out its chain again for each client;
    // a certificate context holds that work ready (about a third of a millisecond saved per login)
    private static SslServerAuthenticationOptions MakeTlsOptions(X509Certificate2 certificate) => new()
    {
        ServerCertificateContext = SslStreamCertificateContext.Create(certificate, additionalCertificates: null),
        ClientCertificateRequired = false,
        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        AllowRenegotiation = false,
    };

    // the TLS handshake holds no thread while it waits for the client. The connection is counted under its address
    // from before the handshake, so one address can't keep more than MaxOpenPerIp handshakes waiting either
    private async Task SetUpSecure(Socket socket, IPEndPoint remote, string? countedIp, bool countedTotal)
    {
        SslStream? tls = null;
        ChtConnection? connection = null;
        try
        {
            tls = new SslStream(new NetworkStream(socket, ownsSocket: false), leaveInnerStreamOpen: false);
            using (var limit = new CancellationTokenSource(Options.TlsHandshakeTimeout))
            {
                await tls.AuthenticateAsServerAsync(_tlsOptions!, limit.Token).ConfigureAwait(false);
            }
            if (_stopped)
            {
                tls.Dispose();
                socket.Close();
                Guard.Release(countedIp, countedTotal);
                return;
            }
            connection = new SecureConnection(this, socket, tls, remote);
            Admit(connection, countedIp, countedTotal);
        }
        catch (Exception e)
        {
            // a port scanner, a plain client on the TLS port or a client that gave up: not an error of the server
            if (e is not (SocketException or ObjectDisposedException or IOException or AuthenticationException or OperationCanceledException))
                Options.Log.Error("ERROR ACCEPTING SECURE CONNECTION ON " + Options.Name, e);
            if (connection != null)
            {
                connection.Disconnect(DisconnectReason.HandlerError, "server: the connection could not be set up");
                connection.SetupDone();
            }
            else
                Guard.Release(countedIp, countedTotal);
            try { tls?.Dispose(); } catch (Exception) { }
            try { socket.Close(); } catch (Exception) { }
        }
    }
    #endregion

    #region Reads and closes (called by ChtConnection)
    // one read: kept bytes (already decrypted) at the front of buffer, then length new ones. Returns how many bytes of an
    // unfinished packet are now kept at the front for the next read
    internal int HandleRead(ChtConnection connection, byte[] buffer, int kept, int length)
    {
        var pipeline = connection.Pipeline;
        if (pipeline != null)
        {
            var handler = OnPacket;
            return handler == null ? 0 : pipeline.Process(connection, buffer, kept, length, handler);
        }
        OnReceive?.Invoke(connection, buffer, length); // raw reads: nothing is ever kept
        return 0;
    }

    internal void ConnectionClosed(ChtConnection connection)
    {
        Interlocked.Increment(ref _disconnecting); // before it leaves the list, so Shutdown always sees one or the other
        _connections.TryRemove(connection, out _);
        if (Interlocked.Exchange(ref connection.Released, 1) == 0)
        {
            Guard.Release(connection.CountedIp, connection.CountedTotal);
            if (connection.Listed) // not when its pipeline couldn't even be made: it was never counted
                Interlocked.Decrement(ref Counters._connections);
        }
        if (!connection.Announced)
        {
            Interlocked.Decrement(ref _disconnecting); // the host never heard of it, so there's nothing to say goodbye to
            return;
        }
        // never call the host from here: a failed send gets us here inside Send, with SendLock and maybe the host's own
        // locks held, and an OnDisconnect that wants one of those would hang both threads
        _disconnects.Add(connection);
    }

    private void RaiseDisconnect(ChtConnection connection)
    {
        try
        {
            OnDisconnect?.Invoke(connection);
        }
        catch (Exception e)
        {
            Options.Log.Error("ERROR DISCONNECTING " + connection, e);
        }
        finally
        {
            Interlocked.Decrement(ref _disconnecting);
        }
    }
    #endregion

    #region Idle check
    private void CheckIdle()
    {
        if (Interlocked.Exchange(ref _checkingIdle, 1) == 1) return;
        try
        {
            var isIdle = Options.IsIdle;
            var timeoutMs = Options.ReceiveTimeoutSeconds * 1000L;
            var cutoff = DateTime.UtcNow.AddSeconds(-Options.IdleSeconds);
            foreach (var c in _connections.Keys)
            {
                if (!c.Alive) continue; // it takes itself off the list once its last packet is handled
                if (timeoutMs > 0 && c.MillisecondsSinceReceive > timeoutMs)
                {
                    c.Disconnect(DisconnectReason.Idle, "server: nothing received for " + Options.ReceiveTimeoutSeconds + " s");
                    continue;
                }
                if (isIdle == null || c.ConnectedAt > cutoff) continue;
                bool idle;
                try { idle = isIdle(c); }
                catch (Exception) { idle = false; }
                if (idle)
                    c.Disconnect(DisconnectReason.Idle, "server: idle connection");
            }
        }
        catch (Exception e)
        {
            Options.Log.Error("ERROR CHECKING IDLE CONNECTIONS ON " + Options.Name, e);
        }
        finally
        {
            Interlocked.Exchange(ref _checkingIdle, 0);
        }
    }
    #endregion

    #region Listen check
    // every so often connect to our own port from this PC and make sure the accept loop picks it up. if it doesn't,
    // log why and reopen the port. otherwise a stuck listener just sits there and nobody new can log in
    private void CheckListening()
    {
        if (_stopped || Interlocked.Exchange(ref _checkingListen, 1) == 1) return;
        try
        {
            if (_socket == null)
            {
                Reopen("trying again after the port could not be opened");
                return;
            }
            if (Probe(out var problem))
            {
                if (_listenFailures > 0)
                    Options.Log.Event(Options.Name + ": accepting new connections again.");
                _listenFailures = 0;
                return;
            }
            if (_stopped) return;
            _listenFailures++;
            Options.Log.Event(string.Format("{0}: port {1} is NOT accepting new connections ({2}). Last connection accepted {3:0} s ago. Open connections: {4}. Reopening the port.",
                Options.Name, Port, problem, TimeSpan.FromTicks(DateTime.UtcNow.Ticks - Interlocked.Read(ref _lastAcceptTicks)).TotalSeconds, _connections.Count));
            Reopen("listen check failed");
        }
        catch (Exception e)
        {
            Options.Log.Error("ERROR IN LISTEN CHECK ON " + Options.Name, e);
        }
        finally
        {
            Interlocked.Exchange(ref _checkingListen, 0);
        }
    }

    private bool Probe(out string? problem)
    {
        problem = null;
        var address = ProbeAddress;
        using var probe = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        probe.Bind(new IPEndPoint(address, 0));
        var localPort = ((IPEndPoint)probe.LocalEndPoint!).Port;
        _probePorts[localPort] = 0;
        try
        {
            var connect = probe.BeginConnect(new IPEndPoint(address, Port), null, null);
            if (!connect.AsyncWaitHandle.WaitOne(ProbeConnectMs))
            {
                problem = "a test connection from this PC got no answer in " + ProbeConnectMs / 1000 + " s";
                return false;
            }
            probe.EndConnect(connect);
            var waited = 0;
            while (_probePorts.ContainsKey(localPort))
            {
                if (_stopped) return true;
                if (waited >= ProbeAcceptMs)
                {
                    problem = "a test connection from this PC was not picked up in " + ProbeAcceptMs / 1000 + " s";
                    return false;
                }
                Thread.Sleep(100);
                waited += 100;
            }
            return true;
        }
        catch (SocketException e)
        {
            problem = "a test connection from this PC failed: " + e.SocketErrorCode;
            return false;
        }
        finally
        {
            _probePorts.TryRemove(localPort, out _);
        }
    }

    // where the check connects to, and from. A port opened on every address answers on 127.0.0.1. A port opened on one
    // address, like 192.168.1.5 on a PC with two network cards, only answers there: asking 127.0.0.1 would always fail and
    // the port would be reopened every 30 seconds for nothing
    private IPAddress ProbeAddress
    {
        get
        {
            var bound = Options.EndPoint.Address;
            if (bound.Equals(IPAddress.Any)) return IPAddress.Loopback;
            if (bound.Equals(IPAddress.IPv6Any)) return IPAddress.IPv6Loopback;
            return bound;
        }
    }

    private bool IsProbe(IPEndPoint remote) =>
        !_probePorts.IsEmpty && remote.Address.Equals(ProbeAddress) && _probePorts.TryRemove(remote.Port, out _);

    /// <summary>Runs the listen check now (for tests and admin tools). True when the port accepted a test connection.</summary>
    public bool CheckListeningNow(out string? problem) => Probe(out problem);
    #endregion
}
