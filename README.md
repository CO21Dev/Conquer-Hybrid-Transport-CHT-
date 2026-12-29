# CHT - Conquer Hybrid Transport

A socket layer for Conquer Online private servers. It takes care of accepting connections, reading, the Conquer
ciphers, splitting the stream into packets and sending stuff back in the right order, so your server code only deals
with whole decrypted packets.

This is the network code from my CO2.1 server (5065 client), pulled out into its own library so other emulators can use
it. Version 1 was a fresh rewrite that turned out to have a bunch of issues, so v2 goes back to the code that has
actually been running with players and builds on that.

## What's new in 2.1

2.1 brings CHT level with the CO2.1 server as of v3.1.97, and borrows four ideas from Spirited's
[Comet](https://gitlab.com/spirited/comet/-/tree/5065) source (see [Credits](#credits)):

- **Faster Blowfish.** Whole 8 byte blocks at a time: about 30% faster encrypting and 50 to 60% faster decrypting,
  same bytes out.
- **No garbage per packet.** Reads, accepts and sends each reuse one socket operation, and sends go through a single
  write loop per connection.
- **Secure ports.** Optional TLS with the client trusting one pinned server key, beside the plain ports.
- **Receive buffers on the pinned heap** (from Comet), so idle players' reads don't fragment memory.
- **Split packets finish in place** (from Comet): the start of a packet waits at the front of the receive buffer and
  the next read lands after it, with no second buffer and no extra copy.
- **Login password helper** (from Comet): `ConquerPassword` reads the RC5 password field of the login packet.
- **Packet workers** (from Comet): optional worker threads that run each client's packets in order, with a flood cap
  and a logout that never overlaps the client's last packet.

[CHANGELOG.md](CHANGELOG.md) has the details and which CO2.1 version or Comet idea each one comes from.

## What it does

**Connections**
- Accept loop that doesn't die. If accepting breaks somehow, it logs it, retries, and every 30 seconds it connects to
  its own port to make sure it still works. If it doesn't, it reopens the port.
- A crowd reconnecting after a restart is taken in order, first come first served.
- Per-IP limits, a connections-per-minute block, a total connection cap, idle timeouts. LAN and your own PC are
  skipped by default so you can test with a few clients. `RefuseNew` closes a port to newcomers without touching
  players already on it.

**Ciphers and packets**
- Login cipher, Blowfish CFB64, and the DH key exchange for the 5017+ game server, all built in, plus the RC5 login
  password field.
- Decrypts *before* framing (the cipher covers the length header so it has to be this way) and finishes packets that
  arrive in pieces.
- Handles the client sending its first game packet in the same read as its key packet.
- Optional secure ports: the same packets inside TLS, with the client trusting one pinned server key. Old clients
  keep using the plain ports until everyone has updated. See [docs/SECURE-PORTS.md](docs/SECURE-PORTS.md).

**Sending and closing**
- Sends go out in the order they were encrypted, even with a bunch of threads sending at once. Partial socket sends
  get finished instead of cut off. A client that stops reading is dropped at 1 MB waiting.
- `DisconnectAfterSend` to send a last packet and then hang up without losing it. Whatever the client sends after that is
  ignored.
- The disconnect event fires once, never while a packet from that same client is still being handled, and never from
  inside your own `Send` call.
- `Shutdown` waits for your disconnect handlers, so players are saved before it returns.

**Threads**
- `OnPacket` runs on network threads, one packet of a client at a time. If your handlers aren't thread safe,
  `PacketWorkers` runs them on a few worker threads instead, each client's packets in order.

**Speed**
- Reads, accepts and sends reuse their socket operations, receive buffers sit on the pinned heap and send buffers are
  pooled, so a busy server makes no garbage per packet.

Some of this can look old-fashioned (Blowfish, a 512 bit key exchange, hand-written socket loops). The ciphers are
what the Conquer client speaks, and the rest was measured on a live server and kept because it held up.
[docs/DESIGN.md](docs/DESIGN.md) goes through each piece and why.

## Requirements

- .NET 8 or newer (the libraries build for net8.0 and net10.0)
- Visual Studio, Rider, or just the `dotnet` command line

## Build and test

```
dotnet build CHT.sln -c Release
dotnet test tests/CHT.Tests -c Release
```

The tests run real sockets on 127.0.0.1: split packets, packed reads, the full key exchange (also one byte at a time),
the login cipher, 8 threads sending at once (also through a socket that takes a few bytes at a time), a client that
stops reading, the connection limits, stop/start of the listener, a 600-client reconnect rush, a client flooding the
server, kicks, saving players on shutdown, logins and game packets over TLS, packets up to the full buffer size split
at random points, the login password against the CO2.1 server's own RC5, packet workers (order, flood cap, logout
order, shutdown), and a few more.

## Quick example

```csharp
using CHT;
using CHT.Conquer;

var game = new ChtServer(new ChtServerOptions
{
    Name = "Game",
    EndPoint = new IPEndPoint(IPAddress.Any, 5816),
});
game.PipelineFactory = c => ConquerPipelines.Game(c);   // starting key, DH exchange, Blowfish, 8 byte seal
game.OnConnect = c => c.State = new MyPlayer(c);
game.OnPacket = (c, packet) => MyDispatcher.Handle((MyPlayer)c.State!, packet);
game.OnDisconnect = c => ((MyPlayer)c.State!).Logout();
game.Start();
```

Sending is `client.Send(bytes)`. It encrypts and queues, and returns false if the client is already gone (no
exceptions to catch when you broadcast to someone who just logged off).

There's a runnable demo in `examples/CHT.SampleServer` that opens 9958 and 5816 and prints what comes in (`--secure` adds the TLS ports 9965 and 5817).

## Plugging it into your server

See [docs/INTEGRATION.md](docs/INTEGRATION.md). Short version: you keep your packet handlers and game code, and swap
your socket class for `ChtServer` / `ChtConnection`.

## Which clients

| Client | Login port | Game port | Pipeline |
| --- | --- | --- | --- |
| 5017 and up (Blowfish + DH) | XOR cipher | Blowfish, key exchange, `TQClient`/`TQServer` seal | `ConquerPipelines.Login` / `ConquerPipelines.Game` |
| Older (XOR on both ports) | XOR cipher | XOR cipher, no seal | `ConquerPipelines.Login` / `ConquerPipelines.LegacyGame` |
| Any of the above, updated for TLS | TLS, no XOR | TLS, no exchange or Blowfish, seal | `ConquerPipelines.SecureLogin` / `ConquerPipelines.SecureGame` |

5065 is what I run. The code it came from has been live on that client; this standalone package has the tests above
but give it a run on your own client before you put players on it. Newer clients that changed the cipher again
(CAST5 and so on) aren't in here yet, but you can add your own `IStreamCipher` / `IHandshake` without touching the core.
See [docs/PROTOCOL.md](docs/PROTOCOL.md).

## Credits

Thanks to Spirited for [Comet](https://gitlab.com/spirited/comet/-/tree/5065), an open source Conquer Online server
for the 5065 client. CHT 2.1 borrows four ideas from Comet's network code and builds on them: keeping receive buffers
out of the garbage collector's way, finishing split packets in the receive buffer itself, the RC5 password cipher for
the login packet, and running packets on worker threads with each client's order kept. The code here is CHT's own,
written to fit its design, but the ideas came from Comet.

## License

MIT, see `LICENSE`.
