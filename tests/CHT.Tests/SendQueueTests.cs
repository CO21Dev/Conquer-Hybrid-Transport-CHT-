using System.Net;
using System.Net.Sockets;
using CHT.Conquer;
using Xunit;

namespace CHT.Tests;

public class SendQueueTests
{
    // a connection whose socket takes at most a few bytes per write, and sometimes makes the writer wait. A real
    // loopback socket hardly ever does either, so without this the "finish the rest of a batch" path is never run
    private sealed class ChoppyConnection(ChtServer server, Socket socket, IPEndPoint remote) : ChtConnection(server, socket, remote)
    {
        private int _calls;
        public int Writes => Volatile.Read(ref _calls);

        protected internal override async ValueTask<int> SendCore(ReadOnlyMemory<byte> data)
        {
            var call = Interlocked.Increment(ref _calls);
            if (call % 7 == 0) await Task.Yield(); // now and then the socket makes us wait
            var take = Math.Min(data.Length, 1 + call % 5);
            return await base.SendCore(data[..take]);
        }
    }

    [Fact]
    public void Partial_writes_finish_every_batch_in_order_under_the_cipher()
    {
        using var server = TestKit.NewServer();
        ChoppyConnection? connection = null;
        server.NewConnection = (socket, remote) => new ChoppyConnection(server, socket, remote);
        server.OnConnect = c => connection = (ChoppyConnection)c; // after the pipeline (and its cipher) is in place
        server.PipelineFactory = _ => new PacketPipeline(ConquerFramer.Game, NewCipher(), null);
        server.Start();
        using var s = TestKit.Connect(server);
        TestKit.WaitFor(() => connection != null);

        // 8 threads send at once; each packet says which thread and which number it is
        const int threads = 8, each = 60;
        var all = Enumerable.Range(0, threads).Select(t => new Thread(() =>
        {
            for (var i = 0; i < each; i++)
            {
                var p = TestKit.Packet((ushort)(2000 + t), 24, (byte)i, seal: true);
                connection!.Send(p);
            }
        })).ToList();
        all.ForEach(t => t.Start());
        all.ForEach(t => t.Join());

        // the client decrypts the whole stream in one go: one byte out of order and the rest is garbage
        var total = threads * each * 32;
        var stream = TestKit.ReadExactly(s, total);
        NewCipher().Decrypt(stream);
        var next = new int[threads];
        for (var at = 0; at < total; at += 32)
        {
            var type = BitConverter.ToUInt16(stream, at + 2) - 2000;
            Assert.InRange(type, 0, threads - 1);
            var expected = TestKit.Packet((ushort)(2000 + type), 24, (byte)next[type]++, seal: true);
            Assert.Equal(expected, stream.AsSpan(at, 32).ToArray());
        }
        Assert.All(next, n => Assert.Equal(each, n));
        Assert.True(connection!.Writes > threads * each, "the socket should have taken the batches in pieces");
        TestKit.WaitFor(() => connection.PendingSend == 0 && !connection.SendInFlight);
    }

    [Fact]
    public void Kick_message_still_arrives_whole_when_the_socket_takes_it_in_pieces()
    {
        using var server = TestKit.NewServer();
        ChoppyConnection? connection = null;
        server.NewConnection = (socket, remote) => new ChoppyConnection(server, socket, remote);
        server.OnConnect = c => connection = (ChoppyConnection)c;
        server.Start();
        using var s = TestKit.Connect(server);
        TestKit.WaitFor(() => connection != null);
        var kick = TestKit.Packet(1004, 200, 7);
        connection!.Send(kick);
        connection.DisconnectAfterSend("server: kicked");
        Assert.Equal(kick, TestKit.ReadExactly(s, kick.Length));
        s.Shutdown(SocketShutdown.Send); // the client hangs up its side, as the real one does
        TestKit.WaitFor(() => !connection.Alive);
        Assert.Equal(0, connection.PendingSend);
    }

    private static BlowfishCfb64 NewCipher()
    {
        var c = new BlowfishCfb64();
        c.SetKey(ConquerPipelines.DefaultGameKey);
        return c;
    }
}
