using System.Net;
using System.Net.Sockets;
using Xunit;

namespace CHT.Tests;

public class AcceptTests
{
    // everyone reconnecting at once after a restart: a crowd of clients is already waiting in the backlog when
    // accepting starts. All of them get in, roughly in the order they arrived, and all are let go again afterwards
    [Fact]
    public void Reconnect_rush_is_taken_in_order_without_nesting()
    {
        // Windows keeps at most about 200 connections waiting in a listen queue and refuses the rest, whatever the
        // backlog asks for, so the rush is smaller there
        var players = OperatingSystem.IsWindows() ? 150 : 600;
        var first = players / 6;
        using var server = TestKit.NewServer(o => new ChtServerOptions
        {
            Name = o.Name, EndPoint = o.EndPoint, ListenCheckSeconds = 0, Log = o.Log,
            Backlog = 1000, MaxOpenPerIp = 0, MaxConnectionsPerMinute = 0,
        });
        var order = new List<int>();
        server.OnConnect = c => { lock (order) order.Add(c.RemoteEndPoint.Port); };
        server.Open(accept: false);

        var peers = new List<Socket>();
        try
        {
            for (var i = 0; i < players; i++)
            {
                var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                s.Connect(new IPEndPoint(IPAddress.Loopback, server.Port));
                peers.Add(s);
            }
            server.StartAcceptingNow();
            TestKit.WaitFor(() => { lock (order) return order.Count == players; }, 20000);

            // several are set up at once on the pool, so neighbours can swap places: the average is what counts
            var earliest = peers.Take(first).Select(p => ((IPEndPoint)p.LocalEndPoint!).Port).ToHashSet();
            double place;
            lock (order) place = Enumerable.Range(0, players).Where(i => earliest.Contains(order[i])).Average();
            Assert.True(place < players / 4, "the first " + first + " to arrive were set up at place " + (int)place + " on average");
        }
        finally
        {
            foreach (var p in peers) p.Close();
        }
        TestKit.WaitFor(() => server.Connections.Count == 0, 10000);
        Assert.Equal(0, server.Counters.Connections);
    }

    // after Stop and Start the port accepts again with a fresh accept operation, and the old one doesn't get in the way
    [Fact]
    public void Accepts_again_after_stop_and_start()
    {
        using var server = TestKit.NewServer();
        var connects = 0;
        server.OnConnect = _ => Interlocked.Increment(ref connects);
        server.Start();
        using (TestKit.Connect(server)) TestKit.WaitFor(() => Volatile.Read(ref connects) == 1);
        for (var round = 2; round <= 4; round++)
        {
            server.Stop();
            server.Start();
            using (TestKit.Connect(server)) TestKit.WaitFor(() => Volatile.Read(ref connects) == round);
        }
    }
}
