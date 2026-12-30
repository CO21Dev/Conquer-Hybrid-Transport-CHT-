# Why CHT is built the way it is

Some of what CHT does can look old at first glance: Begin/End-looking socket code, a 1990s cipher, a 511 bit key
exchange, hand-written loops instead of a networking framework. Most of it is either what the Conquer client demands,
or a choice that was measured on a live server and kept because it held up. This page goes through each piece: what
it does, why it's done that way, and where it came from in the CO2.1 server, so you can check it against code that
runs with players.

## The ciphers: the client decides

| Piece | What it is | Why it's here |
| --- | --- | --- |
| `AuthCipher` | XOR with two fixed 256 byte tables and a counter | The login port of every Conquer client speaks it. |
| `BlowfishCfb64` | Blowfish in 64 bit CFB mode | The game port of the 5017+ clients speaks it, byte for byte like OpenSSL's `BF_cfb64_encrypt`. |
| `DhKeyExchange` | Diffie-Hellman over a fixed 512 bit prime | The game client's key exchange. The prime and the packet layout are in the client. |
| `Rc5` / `ConquerPassword` | RC5-32/12/16 with a fixed key | The 5065-era client encrypts the password field of its login packet with it. |

None of these is a choice a server gets to make: change any of them and the client can't talk to you. They keep the
two ends in step; they are **not** what protects your players. The keys are the same in every client and nothing
proves to the client which server it reached.

What CHT does about that is the **secure port** (CO2.1 v3.1.53): the same packets inside TLS 1.2/1.3, with the
client trusting one pinned server key. Inside TLS no Conquer cipher runs at all. That needs an updated client, so it
runs beside the plain ports until every player has updated. See [SECURE-PORTS.md](SECURE-PORTS.md).

What *is* up to us is how fast and safe the old ciphers run:

- **Blowfish works whole blocks** (CO2.1 v3.1.29). The bytes that finish an open block, then whole 8 byte blocks with
  the running block in two registers, then the bytes that open a new block. The key tables are read through
  references, since every index is in range by construction and the bounds checks were pure cost. About 30% faster
  encrypting and 50 to 60% faster decrypting than the byte-at-a-time loop, with identical output (a test checks it
  against that loop with random keys, IVs and split points, and against a published Blowfish test vector at start-up).
- **No native OpenSSL.** Older Conquer sources call a 32 bit `libeay32.dll` from 2008 through a wrapper, which a
  64 bit server can't load and which made new arrays for every call. CHT's Blowfish and key exchange are plain C#,
  work in place and make no arrays. The key exchange gives the client exactly what OpenSSL 0.9.8 gave it.
- **The server's half of the key exchange comes from a table.** It's always 5 to some big power, so the powers it's
  built from are worked out once at start-up. That makes it about 6 times faster (1.4 ms to 0.23 ms), and it runs for
  everyone who connects, before they've sent a byte: a crowd of 1,000 has its keys in about 0.15 s where it took 0.6 s.
- **Client key checks.** A client public key that isn't hex or is outside 2..P-2 is refused (OpenSSL refused those
  too), and every length in the client's key packet is checked before it's used.

## Reading: one operation, reused, never nested

Each connection reads with one `SocketAsyncEventArgs` it keeps for its whole life (CO2.1 v3.1.29).

- **Why not `BeginReceive`/`EndReceive`:** those make new objects on every read for the garbage collector to clean up.
  With 1,000 players reading many times a second, that's collection pauses everyone feels as lag.
- **Why not `async`/`await` on a `NetworkStream` or `System.IO.Pipelines`:** both are good, general tools. For a
  receive path that decrypts in place and copies out packets, `SocketAsyncEventArgs` is the lowest level .NET offers
  and costs nothing per read. CHT does use `await` where it fits: the send loop and the TLS read loop.
- **Reads that finish at once are handled in a loop, not in a callback.** A client that keeps the socket full makes
  every read finish at once. Handled from the callback, each read nests inside the last until the thread runs out of
  stack and the whole server dies. In a loop, the stack stays flat however fast the client sends.
- **The read buffer is used in place.** The next read starts only after this one is handled, so the pipeline decrypts
  the connection's own buffer and hands out whole packets straight from it. No array per read.
- **The read buffer lives on the pinned object heap.** A socket read pins its buffer for as long as it waits, and an
  idle player's read can wait minutes. Pinned arrays in the normal heap are islands the garbage collector has to work
  around; with hundreds of players that fragments memory. Comet avoids this by allocating every buffer up front for a
  fixed number of connections. CHT allocates each buffer on .NET's pinned object heap instead: the same effect, with
  no memory reserved up front and no connection cap.

## Decrypt first, then cut into packets

The Conquer ciphers cover the length header too, so the length can't be read until the bytes are decrypted.
`PacketPipeline` does it in this order:

1. If the key exchange isn't done, the handshake takes the bytes that belong to it, decrypts only those with the
   starting key, and switches keys. The client doesn't wait for an answer, so whatever follows in the same read is
   already under the new key (CO2.1 v2.48).
2. The rest of the read is decrypted in place.
3. The framer reads lengths and cuts out whole packets. The start of a packet that's still arriving stays at the
   front of the receive buffer, and the next read lands right after it, so the packet is finished in place with no
   second buffer and no joining copy (an idea from Spirited's Comet). Before CO2.1 kept half packets at all, many
   sources dropped the player when TCP split one. The biggest packet must fit in the receive buffer, so CHT refuses a
   pipeline whose `MaxPacketSize` is bigger than `ReceiveBufferSize`; in return the next read always has room.
4. Each whole packet goes to `OnPacket`. If that packet kicked the player, the rest of the read is ignored.

A length that's too small, too big or never arrives closes the connection as a protocol violation. A stream cipher
can't skip bytes, so there's no "drop the bad packet and carry on".

## Accepting: a crowd at once, without falling over

- **One accept operation per listening socket**, reused for every client (CO2.1 v3.1.29). Clients already waiting are
  taken in a loop, first come first served. Before, each waiting client was accepted inside the call for the last one:
  CO2.1 measured 1,000 waiting connections at 679 ms and 3,003 nested calls, and 32 ms and 6 calls after. Enough of
  them overflowed the stack.
- **Each new client is set up on the thread pool** (CO2.1 Rev 58), so a key exchange never holds up the next accept,
  and a backlog of 1,000 lets a crowd reconnect after a restart.
- **Errors are sorted.** A client that gave up before we picked it up is normal. A closed listener is reopened.
  Anything else (no sockets or memory left) waits a second before the next try instead of failing again at once.
- **The listen check** (CO2.1 Rev 88). Every 30 seconds the server connects to its own port from this PC (127.0.0.1, or
  the port's own address when it's opened on just one) and checks the accept loop picks it up. If it doesn't, the reason is logged and the port is reopened. Without it, a listener
  that stopped accepting stayed that way silently: players online were fine, nobody new could log in.

## Sending: one queue, one loop, in cipher order

- **Encrypt and queue under one lock** (`SendLock`). Blowfish CFB is a stream: the client decrypts bytes in exactly the
  order the server encrypted them. If two threads could encrypt in one order and hit the socket in the other, the
  client's cipher falls out of step for good and every later packet is garbage. So encrypting and queueing happen
  together.
- **One write loop per connection** (CO2.1 v3.1.92, `OutgoingQueue`). Batches wait in order; a single `async` loop
  writes them with `Socket.SendAsync`, which reuses its operation inside the socket, so a send makes no garbage. There's
  never a second loop, so batches can't mix on the wire. A write that finishes at once carries on in the same loop.
- **Partial writes are finished** (CO2.1 v2.48). A socket can take part of a batch. The rest goes out next, before
  anything else. Cutting it off is the other way the client's cipher falls out of step.
- **A client that stops reading is dropped** once 1 MB waits for it. Otherwise one stuck client grows the server's
  memory without limit.
- **Batch per tick.** Send a player's packets for one tick in one `Send` call: one encryption pass, one socket write.
  A stream cipher encrypts a batch to the same bytes as the packets one by one.

## Closing: once, at the right moment, without losing the last packet

- **The disconnect event fires once**, however many threads notice the dead socket at the same moment (a read, a send
  and a kick often do).
- **Never while a packet of that client is still being handled.** The connection marks itself busy while a read is
  handled; the event waits for it. Otherwise the host could save and remove a player while one of its packets runs.
- **On threads of its own**, never inside your `Send` or `Disconnect`. A failed send can happen inside `Send`
  with `SendLock` and your own locks held; calling your handler there could hang both threads.
- **Not on the thread pool either** (`DisconnectThreads`). Reads and new connections run on the pool, and most servers
  save the player in this handler, which means waiting for the database. When a crowd drops at once, those saves used to
  take every pool thread and the players still online froze until they were done: with 300 players dropping and 50 ms
  per save, over 2 seconds. Now up to 8 saves run side by side on their own threads and nobody else notices.
- **`DisconnectAfterSend` half-closes** and waits up to 2 seconds for the client to hang up. Closing a socket with
  unread data in it sends a reset, and Windows can throw away the last packet before the client reads it: that's how
  kick messages went missing. Whatever the client sends after the kick is thrown away.
- **`Shutdown` waits for your disconnect handlers**, so players are saved before it returns.

## Limits, built in

Per-address open connections, new connections per minute with a block, a total cap, an idle check for connections
that never finish logging in, and an optional silence timeout. Your own PC and the LAN skip them by default, so you
can test with several clients. These come from CO2.1's security audits (Rev 44, Rev 97): before them, one address
could slowly open connections until the server ran out of sockets.

## Threads: network threads, or packet workers

`OnPacket` runs on a network thread: packets of one client one at a time and in order, different clients at the same
moment. That's the fastest path, and fine when your handlers are thread safe.

Most game handlers aren't. `PacketWorkers` (an idea from Comet's packet processor) runs them on a few worker threads
instead. Each client is given to the worker with the fewest clients when it sends its first packet and stays there,
so its packets keep their order and never run two at once, while different workers run side by side. On top of
Comet's version it adds what CO2.1 learned on a live server:

- **A cap per client.** A client with more than 1,000 packets waiting is dropped. An unbounded queue lets one bot fill
  the server's memory and push everyone else's packets back (CO2.1's stability audit).
- **A logout that never overlaps a packet.** `Finish` drops what the client still had waiting and runs your logout on
  the client's own worker after the packet it may be running now (CO2.1 v2.12).
- **A kick counts right away.** Packets a client still had waiting when you kicked it aren't handled anymore.
- **No garbage per packet.** Copies go into pooled arrays; the queue holds structs.
- **Slow packets are logged**, since every client on that worker waits for them (CO2.1 Rev 95).

## Things that sound faster but aren't

Tried and measured on a 4 core machine with 48 byte packets, so nobody has to wonder about them again. The short
version: sending one small packet takes around 3.5 microseconds, and about two thirds of that is the operating system.

| Idea | What happened |
| --- | --- |
| Blowfish with the loop written out by hand, or with SIMD | No gain encrypting. Each block needs the one before it, so there's nothing to do side by side. |
| Decrypting 4 blocks at once | 2.3 times faster, but it saves 0.12 microseconds per packet. Not worth the extra code. |
| `Channel<T>` for the packet workers | The same speed when busy. |
| The new `System.Threading.Lock` | The same as `lock` on an object here. |
| Moving every send to another thread and joining packets there | Twice as fast for a server that sends 10 small packets per player per tick, but about 45% more work for single packets. Sending one batch per tick yourself beats both. |

What does help is one `Send` per player per tick: 10 packets in one batch cost less than a third of what they cost one
by one.

## What CHT leaves to you

Everything above the packet: what a packet means, accounts, characters, the game loop. [INTEGRATION.md](INTEGRATION.md)
shows how to wire it up.

## Credits

Four of the ideas above come from Spirited's [Comet](https://gitlab.com/spirited/comet/-/tree/5065) server: receive
buffers kept out of the garbage collector's way, split packets finished in the receive buffer, the RC5 password
cipher, and worker threads that keep each client's packet order. CHT's versions are written to fit its own design.
