using System.Collections.Concurrent;
using CHT.Conquer;
using Xunit;

namespace CHT.Tests;

/// <summary>
/// Packets split across reads are finished in the receive buffer itself: the start stays at the front and the next
/// read lands after it. These push that with packets up to the full buffer size and random split points.
/// </summary>
public class SplitPacketTests
{
    [Fact]
    public void Random_splits_with_packets_up_to_the_buffer_size_all_arrive_whole_under_the_cipher()
    {
        var got = new ConcurrentQueue<byte[]>();
        using var server = TestKit.NewServer(); // 4 KB receive buffer
        server.PipelineFactory = _ => new PacketPipeline(ConquerFramer.Game, NewCipher(), null, maxPacketSize: 4096);
        server.OnPacket = (_, p) => got.Enqueue(p.ToArray());
        server.Start();
        using var s = TestKit.Connect(server);

        var rnd = new Random(21);
        var sent = new List<byte[]>();
        var stream = new List<byte>();
        for (var i = 0; i < 120; i++)
        {
            // mostly small, some at or near the 4 KB limit (length field + 8 byte seal = whole packet)
            var size = i % 10 == 0 ? 4088 - rnd.Next(0, 3) : rnd.Next(4, 600);
            var p = TestKit.Packet((ushort)(1000 + i), size, (byte)i, seal: true);
            sent.Add(p);
            stream.AddRange(p);
        }
        var bytes = stream.ToArray();
        NewCipher().Encrypt(bytes);
        for (var at = 0; at < bytes.Length;)
        {
            var n = Math.Min(rnd.Next(1, 5000), bytes.Length - at);
            s.Send(bytes, at, n, System.Net.Sockets.SocketFlags.None);
            at += n;
            if (rnd.Next(4) == 0) Thread.Sleep(2); // let some reads end part-way through a packet
        }
        TestKit.WaitFor(() => got.Count == sent.Count, 10000);
        Assert.Equal(sent, got.ToArray());
    }

    [Fact]
    public void A_pipeline_bigger_than_the_receive_buffer_is_refused_with_a_clear_reason()
    {
        var log = new QuietLog();
        using var server = TestKit.NewServer(o => new ChtServerOptions
        {
            Name = o.Name, EndPoint = o.EndPoint, ListenCheckSeconds = 0, Log = log, ReceiveBufferSize = 1024,
        });
        server.PipelineFactory = _ => new PacketPipeline(ConquerFramer.Login, null, null, maxPacketSize: 4096);
        server.Start();
        using var s = TestKit.Connect(server);
        Assert.True(TestKit.WaitClosed(s));
        lock (log.Lines) Assert.Contains(log.Lines, l => l.Contains("ReceiveBufferSize is 1024"));
    }

    private static BlowfishCfb64 NewCipher()
    {
        var c = new BlowfishCfb64();
        c.SetKey(ConquerPipelines.DefaultGameKey);
        return c;
    }
}
