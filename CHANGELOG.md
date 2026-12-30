# Changelog

Each entry says which CO2.1 server version the change comes from, so you can see the code here is the same code that
runs with players.

## 2.1.0 (in progress)

Brings CHT up to date with the CO2.1 server's network code as of v3.1.97, and borrows four ideas from Spirited's
[Comet](https://gitlab.com/spirited/comet/-/tree/5065) (marked "idea from Comet" below).

- **Blowfish is faster** (CO2.1 v3.1.29). Whole 8 byte blocks are worked at once and the key tables are read without
  bounds checks. Same bytes out as before, checked against the old loop with random keys, IVs and split points.
  On one test machine: encrypting 91 to 121 MB/s, decrypting 86 to 135 MB/s.
- **Reads make no garbage** (CO2.1 v3.1.29). Each connection reads with one `SocketAsyncEventArgs` it keeps for its
  whole life, in place of `BeginReceive`/`EndReceive`, which made new objects on every read.
- **Accepting reuses one operation and never spins** (CO2.1 v3.1.29). The accept loop runs on one
  `SocketAsyncEventArgs` per listening socket. A crowd already waiting is taken in a loop, first come first served.
  An accept error other than a client giving up (out of sockets or memory) now waits a second before trying again,
  where 2.0 could retry in a tight loop.
- **One write loop per connection** (CO2.1 v3.1.92). Sends go through `OutgoingQueue`: the batches in order and a
  single `async` loop that writes them with `Socket.SendAsync`. It replaced a chain of `BeginSend`/`EndSend` callbacks
  with an object per batch. Order, partial writes, the 1 MB limit for a client that stops reading, `SendDrained` and
  `DisconnectAfterSend` work as before.
  - API: the protected `BeginSendCore`/`EndSendCore` pair is now one `protected internal virtual ValueTask<int>
    SendCore(ReadOnlyMemory<byte>)`. Only code that overrode those two needs a change.
- **Secure ports** (CO2.1 v3.1.53). Set `ChtServerOptions.Certificate` and a port speaks TLS 1.2/1.3; the same packets
  go inside it, with no Conquer cipher. `ChtServerKey` makes and keeps the server's key and its pin for clients.
  `ConquerPipelines.SecureLogin` and `SecureGame`, `ChtConnection.Secure`, and `ChtServer.RefuseNew` for retiring the
  plain ports once clients have updated. See [docs/SECURE-PORTS.md](docs/SECURE-PORTS.md).
- **Receive buffers on the pinned heap.** A socket read pins its buffer while it waits, and an idle player's read
  waits a long time; in the normal heap those pinned buffers fragment memory. Comet solves the same problem by
  allocating every buffer up front for a fixed connection count. CHT puts each buffer on .NET's pinned object heap
  instead, which needs no up-front memory and no connection cap.
- **Split packets finish in place** (idea from Comet). The start of a packet still arriving stays at the front of the
  receive buffer and the next read lands right after it, so there's no second buffer and no joining copy. A pipeline
  whose `MaxPacketSize` is bigger than `ReceiveBufferSize` is now refused with a clear log line, since the biggest
  packet has to fit in the buffer; that also guarantees the next read always has room.
- **Login password helper** (idea from Comet, checked against CO2.1). `Rc5` and `ConquerPassword` read the 16 byte
  password field of the 1086 login packet (and write it, for test clients). The key schedule is made once and shared
  safely by every thread, nothing is unsafe code, and the decrypted bytes are wiped once the string is made.
- **Packet workers** (idea from Comet's packet processor). Optional `PacketWorkers`: a few worker threads, each client
  given to the least busy one so its packets keep their order and never run two at once. Added on top of Comet's: a
  cap per client (1,000 waiting, then it is dropped with `DisconnectReason.QueueOverflow`), `Finish` to run a logout on
  the client's own worker after the packet it's running and drop the rest, no garbage per packet, slow packet logging,
  and `Stop` to finish what's queued on shutdown.
- **Faults found going through the whole code again**, each with a test that failed before:
  - A crowd dropping at once no longer freezes everyone else. `OnDisconnect` runs on up to 8 threads of its own instead
    of the thread pool, which reads and new connections need. 300 players dropping with 50 ms per save: the worst
    answer for the others went from 2.2 s to 3 ms.
  - With `PacketWorkers`, packets a client already had waiting no longer run after you kicked it.
  - `PacketWorkers.Finish` during `Stop` no longer runs the logout while one of that player's packets is being handled.
  - The listen check works on a port opened on one address. Before, it failed every time and reopened the port every 30 s.
  - A connection whose pipeline can't be made no longer counts the open connections down to -1, and the host doesn't get
    an `OnDisconnect` for a client it never got an `OnConnect` for.
  - A client still being set up when `Shutdown` runs is closed instead of slipping in after it.
  - A full server logs at most 20 refusals a minute, then one line with how many more there were. The `Limited` event
    still tells you about each one.
- **Connecting costs less.** The server's half of the key exchange comes from a table made at start-up (1.4 ms to
  0.23 ms per client), and a TLS port makes its certificate context once instead of for every client (about 20% less
  work per handshake).
- **Docs that say why.** New [docs/DESIGN.md](docs/DESIGN.md) goes through each piece (ciphers, reads, framing,
  accepts, sends, closing, limits): what it does, why it's built that way and which CO2.1 version it comes from.
  The README, INTEGRATION and PROTOCOL pages cover the secure ports, and the sample server opens them with
  `--secure`. Version is now 2.1.0-preview.1.
- Tests: 28 to 60, passing on .NET 8 and .NET 10.

## 2.0.0-preview.1

The CO2.1 socket layer as a standalone library. See the README.
