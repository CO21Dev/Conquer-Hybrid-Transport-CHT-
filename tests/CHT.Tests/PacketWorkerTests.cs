using System.Collections.Concurrent;
using System.Net.Sockets;
using CHT.Conquer;
using Xunit;

namespace CHT.Tests;

public class PacketWorkerTests
{
    private static ChtServer PlainServer(PacketWorkers workers, int maxPacket = 1024)
    {
        var server = TestKit.NewServer();
        server.PipelineFactory = _ => new PacketPipeline(ConquerFramer.Login, null, null, maxPacket);
        server.OnPacket = workers.Enqueue;
        return server;
    }

    private static byte[] Numbered(int n)
    {
        var p = TestKit.Packet(1001, 12, 0);
        BitConverter.GetBytes(n).CopyTo(p, 4);
        return p;
    }

    private static int NumberOf(ReadOnlySpan<byte> p) => BitConverter.ToInt32(p[4..]);

    [Fact]
    public void Each_clients_packets_run_in_order_and_never_two_at_once()
    {
        const int clients = 6, each = 300;
        var seen = new ConcurrentDictionary<ChtConnection, List<int>>();
        var busy = new ConcurrentDictionary<ChtConnection, int>();
        var overlap = 0;
        using var workers = new PacketWorkers((c, p) =>
        {
            if (busy.AddOrUpdate(c, 1, (_, n) => n + 1) > 1) Interlocked.Increment(ref overlap);
            Thread.SpinWait(200);
            seen.GetOrAdd(c, _ => new List<int>()).Add(NumberOf(p));
            busy.AddOrUpdate(c, 0, (_, n) => n - 1);
        }, new QuietLog(), workers: 3);
        using var server = PlainServer(workers);
        server.Start();
        var sockets = Enumerable.Range(0, clients).Select(_ => TestKit.Connect(server)).ToList();
        try
        {
            Parallel.ForEach(sockets, s =>
            {
                for (var i = 0; i < each; i++) s.Send(Numbered(i));
            });
            TestKit.WaitFor(() => seen.Values.Sum(l => l.Count) == clients * each, 10000);
            Assert.Equal(0, overlap);
            Assert.All(seen.Values, l => Assert.Equal(Enumerable.Range(0, each), l));
        }
        finally
        {
            sockets.ForEach(s => s.Close());
        }
    }

    [Fact]
    public void Finish_drops_waiting_packets_and_runs_the_logout_after_the_running_one()
    {
        var gate = new ManualResetEventSlim();
        var handled = new ConcurrentQueue<int>();
        var events = new ConcurrentQueue<string>();
        using var workers = new PacketWorkers((_, p) =>
        {
            var n = NumberOf(p);
            if (n == 0) { events.Enqueue("first started"); gate.Wait(5000); events.Enqueue("first done"); }
            handled.Enqueue(n);
        }, new QuietLog(), workers: 1);
        using var server = PlainServer(workers);
        server.OnDisconnect = c => workers.Finish(c, _ => events.Enqueue("logout"));
        server.Start();
        using (var s = TestKit.Connect(server))
        {
            s.Send(Numbered(0));
            TestKit.WaitFor(() => events.Contains("first started"));
            for (var i = 1; i <= 10; i++) s.Send(Numbered(i)); // these wait behind packet 0
            TestKit.WaitFor(() => workers.Queued == 10);
        }
        Thread.Sleep(200); // the client is gone; OnDisconnect has asked for the logout
        Assert.DoesNotContain("logout", events); // not while packet 0 is still running
        gate.Set();
        TestKit.WaitFor(() => events.Contains("logout"));
        Assert.Equal(new[] { "first started", "first done", "logout" }, events.ToArray());
        Assert.Equal(new[] { 0 }, handled.ToArray()); // the 10 waiting packets were dropped
    }

    [Fact]
    public void A_flooding_client_is_dropped_at_the_cap()
    {
        var gate = new ManualResetEventSlim();
        using var workers = new PacketWorkers((_, _) => gate.Wait(5000), new QuietLog(), workers: 1, maxQueuedPerConnection: 5);
        using var server = PlainServer(workers);
        DisconnectReason? reason = null;
        server.OnDisconnect = c => { reason = c.Reason; workers.Finish(c); };
        server.Start();
        using var s = TestKit.Connect(server);
        try
        {
            for (var i = 0; i < 20; i++) s.Send(Numbered(i));
        }
        catch (SocketException)
        {
            // the server can drop the client before it has sent all 20: that's the point of the test
        }
        Assert.True(TestKit.WaitClosed(s));
        TestKit.WaitFor(() => reason != null);
        Assert.Equal(DisconnectReason.QueueOverflow, reason);
        gate.Set();
    }

    [Fact]
    public void A_handler_that_throws_is_logged_and_the_worker_carries_on()
    {
        var log = new QuietLog();
        var handled = new ConcurrentQueue<int>();
        using var workers = new PacketWorkers((_, p) =>
        {
            var n = NumberOf(p);
            if (n == 1) throw new InvalidOperationException("boom");
            handled.Enqueue(n);
        }, log, workers: 1);
        using var server = PlainServer(workers);
        server.Start();
        using var s = TestKit.Connect(server);
        for (var i = 0; i < 3; i++) s.Send(Numbered(i));
        TestKit.WaitFor(() => handled.Count == 2);
        Assert.Equal(new[] { 0, 2 }, handled.ToArray());
        lock (log.Lines) Assert.Contains(log.Lines, l => l.Contains("boom"));
    }

    [Fact]
    public void Stop_finishes_what_is_queued_and_runs_logouts_that_come_after()
    {
        var handled = 0;
        var workers = new PacketWorkers((_, _) => { Thread.Sleep(5); Interlocked.Increment(ref handled); }, new QuietLog(), workers: 2);
        var logouts = 0;
        using var server = PlainServer(workers);
        server.OnDisconnect = c => workers.Finish(c, _ => Interlocked.Increment(ref logouts));
        server.Start();
        using (var s = TestKit.Connect(server))
        {
            for (var i = 0; i < 40; i++) s.Send(Numbered(i));
            TestKit.WaitFor(() => Volatile.Read(ref handled) + workers.Queued == 40);
            Assert.True(workers.Stop(TimeSpan.FromSeconds(5)));
            Assert.Equal(40, Volatile.Read(ref handled));
        }
        TestKit.WaitFor(() => Volatile.Read(ref logouts) == 1); // after Stop, Finish runs the logout right away
    }
}
