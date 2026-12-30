using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using CHT.Conquer;
using Xunit;

namespace CHT.Tests;

// one test per fault found in the December 2026 check of the whole code: each of these failed before its fix
public class FaultTests
{
    private static List<string> LinesOf(ChtServer server)
    {
        var lines = ((QuietLog)server.Options.Log).Lines;
        lock (lines) return lines.ToList();
    }

    [Fact]
    public void Listen_check_passes_on_a_port_opened_on_one_address()
    {
        // 127.0.0.2 stands in for a network card's own address: nothing answers on 127.0.0.1 for this port
        using var server = new ChtServer(new ChtServerOptions
        {
            EndPoint = new IPEndPoint(IPAddress.Parse("127.0.0.2"), 0), ListenCheckSeconds = 0, Log = new QuietLog(),
        });
        server.Start();
        Assert.True(server.CheckListeningNow(out var problem), problem);
        Assert.Empty(LinesOf(server));
        Assert.Equal(0, server.Counters.Accepted); // the check itself never counts as a client
    }

    [Fact]
    public void Packets_waiting_for_a_worker_dont_run_after_a_kick()
    {
        using var server = TestKit.NewServer();
        var handled = 0;
        using var gate = new ManualResetEventSlim();
        using var workers = new PacketWorkers((c, _) =>
        {
            gate.Wait();
            if (Interlocked.Increment(ref handled) == 1) c.DisconnectAfterSend("server: kicked");
        }, new QuietLog(), workers: 1);
        server.PipelineFactory = _ => new PacketPipeline(ConquerFramer.Login);
        server.OnPacket = workers.Enqueue;
        server.OnDisconnect = c => workers.Finish(c);
        server.Start();
        using var s = TestKit.Connect(server);
        for (var i = 0; i < 50; i++) s.Send(TestKit.Packet(1, 16, 0));
        TestKit.WaitFor(() => workers.Queued == 49); // the first is being handled
        gate.Set();
        TestKit.WaitFor(() => workers.Queued == 0);
        Assert.Equal(1, handled);
    }

    [Fact]
    public void Logout_waits_for_the_packet_being_handled_while_the_workers_stop()
    {
        using var server = TestKit.NewServer();
        var connections = new List<ChtConnection>();
        bool inPacket = false, overlapped = false, loggedOut = false;
        using var started = new CountdownEvent(2);
        var workers = new PacketWorkers((_, _) =>
        {
            Volatile.Write(ref inPacket, true);
            started.Signal();
            Thread.Sleep(300);
            Volatile.Write(ref inPacket, false);
        }, new QuietLog(), workers: 1);
        server.PipelineFactory = _ => new PacketPipeline(ConquerFramer.Login);
        server.OnPacket = workers.Enqueue;
        server.OnConnect = c => { lock (connections) connections.Add(c); };
        server.Start();
        using var s1 = TestKit.Connect(server);
        TestKit.WaitFor(() => server.Counters.Connections == 1);
        using var s2 = TestKit.Connect(server);
        TestKit.WaitFor(() => { lock (connections) return connections.Count == 2; });
        s1.Send(TestKit.Packet(1, 16, 0));
        TestKit.WaitFor(() => started.CurrentCount == 1);
        s2.Send(TestKit.Packet(1, 16, 0));
        Assert.True(started.Wait(5000)); // the second client's packet is being handled now
        var stopping = new Thread(() => workers.Stop(TimeSpan.FromSeconds(5)));
        stopping.Start();
        Thread.Sleep(50); // the worker is told to stop but is still busy
        workers.Finish(connections[1], _ => { overlapped = Volatile.Read(ref inPacket); loggedOut = true; });
        stopping.Join();
        Assert.True(loggedOut);
        Assert.False(overlapped);

        // once the worker has ended, a logout still runs
        var late = false;
        workers.Finish(connections[0], _ => late = true);
        Assert.True(late);
    }

    [Fact]
    public void A_connection_whose_pipeline_cant_be_made_isnt_counted_or_announced()
    {
        using var server = TestKit.NewServer();
        var goodbyes = 0;
        server.PipelineFactory = _ => throw new InvalidOperationException("no pipeline today");
        server.OnDisconnect = _ => Interlocked.Increment(ref goodbyes);
        server.Start();
        using var s = TestKit.Connect(server);
        Assert.True(TestKit.WaitClosed(s));
        Thread.Sleep(100);
        Assert.Equal(0, server.Counters.Connections);
        Assert.Equal(0, goodbyes);
    }

    [Fact]
    public void Nobody_slips_in_while_the_server_shuts_down()
    {
        using var server = TestKit.NewServer();
        using var settingUp = new ManualResetEventSlim();
        using var goOn = new ManualResetEventSlim();
        var connects = 0;
        server.PipelineFactory = _ => { settingUp.Set(); goOn.Wait(); return new PacketPipeline(ConquerFramer.Login); };
        server.OnConnect = _ => Interlocked.Increment(ref connects);
        server.Start();
        using var s = TestKit.Connect(server);
        Assert.True(settingUp.Wait(5000));
        server.Shutdown(TimeSpan.FromSeconds(1)); // the client is still being set up, so it isn't on the list yet
        goOn.Set();
        Assert.True(TestKit.WaitClosed(s));
        TestKit.WaitFor(() => server.Connections.Count == 0);
        Assert.Equal(0, connects);
    }

    [Fact]
    public void A_full_server_doesnt_log_every_refusal()
    {
        using var server = TestKit.NewServer(o => new ChtServerOptions
        {
            Name = o.Name, EndPoint = o.EndPoint, ListenCheckSeconds = 0, MaxConnections = 1, Log = o.Log,
        });
        var told = 0;
        server.Guard.Limited += (_, _) => Interlocked.Increment(ref told);
        server.Start();
        using var first = TestKit.Connect(server);
        TestKit.WaitFor(() => server.Counters.Connections == 1);
        for (var i = 0; i < 100; i++)
        {
            using var s = TestKit.Connect(server);
            Assert.True(TestKit.WaitClosed(s));
        }
        Assert.Equal(20, LinesOf(server).Count);
        Assert.Equal(100, told); // the event still tells the host about every one
        server.Guard.NewMinute();
        Assert.Contains("80 more refusals", LinesOf(server)[^1]);
    }

    [Fact]
    public void A_crowd_dropping_doesnt_freeze_the_players_who_stay()
    {
        using var server = TestKit.NewServer(maxOpenPerIp: 0);
        int saved = 0, saving = 0, mostAtOnce = 0;
        server.PipelineFactory = _ => new PacketPipeline(ConquerFramer.Login);
        server.OnPacket = (c, packet) => c.Send(packet);
        server.OnDisconnect = _ =>
        {
            var now = Interlocked.Increment(ref saving);
            lock (server) mostAtOnce = Math.Max(mostAtOnce, now);
            Thread.Sleep(50); // a save waiting for the database
            Interlocked.Decrement(ref saving);
            Interlocked.Increment(ref saved);
        };
        server.Start();
        using var staying = TestKit.Connect(server);
        var crowd = Enumerable.Range(0, 150).Select(_ => TestKit.Connect(server)).ToList();
        TestKit.WaitFor(() => server.Counters.Connections == 151);
        crowd.ForEach(s => s.Dispose());

        // with the saves on the thread pool this took over a second on a 4 core machine
        var worst = TimeSpan.Zero;
        while (Volatile.Read(ref saved) < 150)
        {
            var at = Stopwatch.GetTimestamp();
            staying.Send(TestKit.Packet(1, 16, 0));
            TestKit.ReadExactly(staying, 16);
            var took = Stopwatch.GetElapsedTime(at);
            if (took > worst) worst = took;
            Thread.Sleep(5);
        }
        Assert.True(worst < TimeSpan.FromMilliseconds(500), "worst answer took " + worst.TotalMilliseconds + " ms");
        Assert.InRange(mostAtOnce, 1, DisconnectThreads.Most);
    }

    [Fact]
    public void Public_key_from_the_table_is_the_same_as_the_plain_way()
    {
        for (var i = 0; i < 200; i++)
        {
            var exchange = new DhKeyExchange();
            exchange.CreateServerKeyPacket();
            var (fast, plain) = exchange.PublicKeyBothWays();
            Assert.Equal(plain, fast);
        }
    }
}
