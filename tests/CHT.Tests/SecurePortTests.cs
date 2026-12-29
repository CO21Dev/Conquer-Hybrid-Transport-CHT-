using System.Collections.Concurrent;
using System.Net.Security;
using System.Security.Authentication;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using CHT.Conquer;
using Xunit;

namespace CHT.Tests;

public class SecurePortTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("cht-tls-").FullName;
    private readonly X509Certificate2 _key;

    public SecurePortTests() => _key = ChtServerKey.LoadOrCreate(_folder);

    public void Dispose()
    {
        _key.Dispose();
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    private ChtServer SecureServer(Func<ChtConnection, PacketPipeline> pipeline, TimeSpan? handshake = null)
    {
        var log = new QuietLog();
        return new ChtServer(new ChtServerOptions
        {
            Name = "Secure",
            EndPoint = new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, 0),
            ListenCheckSeconds = 0,
            Log = log,
            Certificate = _key,
            TlsHandshakeTimeout = handshake ?? TimeSpan.FromSeconds(15),
        }) { PipelineFactory = pipeline };
    }

    // the client side, as docs/SECURE-PORTS.md tells client makers: accept the server only by its pin
    private static SslStream ConnectPinned(ChtServer server, string pin)
    {
        var socket = TestKit.Connect(server);
        var tls = new SslStream(new NetworkStream(socket, ownsSocket: true), false,
            (_, certificate, _, _) => certificate != null && ChtServerKey.Pin(new X509Certificate2(certificate)) == pin);
        try
        {
            tls.AuthenticateAsClient("cht-server");
        }
        catch
        {
            tls.Dispose(); // hang up, as a real client does when the pin doesn't match
            throw;
        }
        tls.ReadTimeout = 5000;
        return tls;
    }

    private static byte[] ReadExactly(Stream s, int count)
    {
        var b = new byte[count];
        s.ReadExactly(b);
        return b;
    }

    [Fact]
    public void Key_is_made_once_and_kept()
    {
        var pin = File.ReadAllText(Path.Combine(_folder, ChtServerKey.DefaultPinFileName)).Trim();
        Assert.Equal(44, pin.Length);
        Assert.Equal(ChtServerKey.Pin(_key), pin);
        using var again = ChtServerKey.LoadOrCreate(_folder);
        Assert.Equal(pin, ChtServerKey.Pin(again)); // the same key, not a new one
    }

    [Fact]
    public void Login_inside_tls_has_no_xor_cipher_and_both_ways_work()
    {
        var got = new ConcurrentQueue<byte[]>();
        using var server = SecureServer(ConquerPipelines.SecureLogin);
        server.OnPacket = (c, p) => { got.Enqueue(p.ToArray()); c.Send(TestKit.Packet(1055, 32, 9)); };
        ChtConnection? seen = null;
        server.OnConnect = c => seen = c;
        server.Start();
        using var tls = ConnectPinned(server, ChtServerKey.Pin(_key));
        var login = TestKit.Packet(1051, 52, 4);
        tls.Write(login.AsSpan(0, 3)); tls.Flush(); Thread.Sleep(30); // split on purpose
        tls.Write(login.AsSpan(3)); tls.Flush();
        TestKit.WaitFor(() => got.Count == 1);
        Assert.Equal(login, got.Single());
        Assert.True(seen!.Secure);
        Assert.Equal(TestKit.Packet(1055, 32, 9), ReadExactly(tls, 32));
    }

    [Fact]
    public void Game_inside_tls_has_no_key_exchange_and_keeps_the_seals()
    {
        var got = new ConcurrentQueue<byte[]>();
        using var server = SecureServer(c => ConquerPipelines.SecureGame(c));
        server.OnPacket = (c, p) => got.Enqueue(p.ToArray());
        server.OnConnect = c => c.Send(TestKit.Packet(1004, 40, 1, seal: true)); // nothing else comes first
        server.Start();
        using var tls = ConnectPinned(server, ChtServerKey.Pin(_key));
        Assert.Equal(TestKit.Packet(1004, 40, 1, seal: true), ReadExactly(tls, 48));
        var a = TestKit.Packet(1052, 28, 2, seal: true);
        var b = TestKit.Packet(1010, 24, 3, seal: true);
        tls.Write(a.Concat(b).ToArray()); tls.Flush();
        TestKit.WaitFor(() => got.Count == 2);
        Assert.Equal(new[] { a, b }, got.ToArray());
    }

    [Fact]
    public void A_client_with_another_pin_refuses_the_server()
    {
        using var server = SecureServer(ConquerPipelines.SecureLogin);
        server.Start();
        Assert.ThrowsAny<AuthenticationException>(() => ConnectPinned(server, "not-our-servers-pin-0000000000000000000000=").Dispose());
        // with TLS 1.3 the server can finish its side before the client's refusal arrives; either way it is let go
        TestKit.WaitFor(() => server.Connections.Count == 0);
    }

    [Fact]
    public void A_plain_client_or_a_silent_one_never_gets_in()
    {
        using var server = SecureServer(ConquerPipelines.SecureLogin, handshake: TimeSpan.FromMilliseconds(500));
        var connects = 0;
        server.OnConnect = _ => Interlocked.Increment(ref connects);
        server.Start();
        using (var plain = TestKit.Connect(server))
        {
            plain.Send(TestKit.Packet(1051, 52, 4)); // a login packet where a TLS hello should be
            Assert.True(TestKit.WaitClosed(plain));
        }
        using (var silent = TestKit.Connect(server))
            Assert.True(TestKit.WaitClosed(silent, 5000)); // says nothing: closed after the handshake timeout
        Assert.Equal(0, Volatile.Read(ref connects));
        Assert.Equal(0, server.Counters.Connections);
    }

    [Fact]
    public void Kick_inside_tls_arrives_before_the_hang_up()
    {
        using var server = SecureServer(ConquerPipelines.SecureLogin);
        server.OnConnect = c => { c.Send(TestKit.Packet(1004, 100, 5)); c.DisconnectAfterSend("server: full"); };
        DisconnectReason? reason = null;
        server.OnDisconnect = c => reason = c.Reason;
        server.Start();
        using var tls = ConnectPinned(server, ChtServerKey.Pin(_key));
        Assert.Equal(TestKit.Packet(1004, 100, 5), ReadExactly(tls, 100));
        tls.Close();
        TestKit.WaitFor(() => reason != null);
        Assert.Equal(DisconnectReason.Host, reason);
    }

    [Fact]
    public void RefuseNew_closes_new_connections_and_keeps_old_ones()
    {
        var got = new ConcurrentQueue<byte[]>();
        using var server = TestKit.NewServer();
        server.PipelineFactory = _ => new PacketPipeline(ConquerFramer.Login);
        server.OnPacket = (_, p) => got.Enqueue(p.ToArray());
        server.Start();
        using var old = TestKit.Connect(server);
        TestKit.WaitFor(() => server.Connections.Count == 1);
        server.RefuseNew = true;
        using (var late = TestKit.Connect(server))
            Assert.True(TestKit.WaitClosed(late));
        old.Send(TestKit.Packet(1001, 12, 0));
        TestKit.WaitFor(() => got.Count == 1);
        Assert.Equal(1, server.Counters.Refused);
        server.RefuseNew = false;
        using var next = TestKit.Connect(server);
        TestKit.WaitFor(() => server.Connections.Count == 2);
    }
}
