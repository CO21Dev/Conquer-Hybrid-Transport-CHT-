using System.Buffers;

namespace CHT;

/// <summary>Called with each whole packet. The bytes are only valid during the call: copy them to keep them.</summary>
public delegate void PacketHandler(ChtConnection connection, ReadOnlySpan<byte> packet);

/// <summary>
/// The receive side of one connection: handshake bytes first, then decryption in place, then framing into whole
/// packets, keeping an unfinished packet for the next read. One instance per connection.
/// </summary>
/// <remarks>
/// <para>
/// This is the receive pattern of CO2.1's GameServer.OnReceive (v2.48), moved out of the game code so any server can
/// use it. Decryption happens before framing because the Conquer ciphers cover the length header too.
/// </para>
/// <para>
/// The start of an unfinished packet stays at the front of the connection's receive buffer and the next read lands
/// right after it, so a packet split across reads is finished in place, with no second buffer and no joining copy
/// (the idea is Comet's). That's why <see cref="MaxPacketSize"/> may not be bigger than the receive buffer: the server
/// refuses such a pipeline. Since a kept part is always shorter than the biggest packet, the next read always has room.
/// </para>
/// </remarks>
public sealed class PacketPipeline
{
    /// <summary>Creates a pipeline.</summary>
    /// <param name="framer">Finds packet boundaries in decrypted bytes.</param>
    /// <param name="cipher">The connection's cipher, or null for plain traffic.</param>
    /// <param name="handshake">A handshake that runs before normal packets, or null.</param>
    /// <param name="maxPacketSize">
    /// The largest packet accepted, trailer included. A bigger one closes the connection. At most the server's
    /// <see cref="ChtServerOptions.ReceiveBufferSize"/>.
    /// </param>
    public PacketPipeline(IPacketFramer framer, IStreamCipher? cipher = null, IHandshake? handshake = null, int maxPacketSize = 4096)
    {
        ArgumentNullException.ThrowIfNull(framer);
        if (maxPacketSize < 4) throw new ArgumentOutOfRangeException(nameof(maxPacketSize));
        Framer = framer;
        Cipher = cipher;
        Handshake = handshake;
        MaxPacketSize = maxPacketSize;
    }

    /// <summary>The packet framer.</summary>
    public IPacketFramer Framer { get; }

    /// <summary>
    /// The connection's cipher. A handshake may change its key while it runs; do that under
    /// <see cref="ChtConnection.SendLock"/> so no send is encrypting at the same moment.
    /// </summary>
    public IStreamCipher? Cipher { get; set; }

    /// <summary>The handshake, or null.</summary>
    public IHandshake? Handshake { get; }

    /// <summary>The largest packet accepted.</summary>
    public int MaxPacketSize { get; }

    /// <summary>Bytes of an unfinished packet kept for the next read.</summary>
    public int PendingLength { get; private set; }

    /// <summary>
    /// Handles one read. The first <paramref name="kept"/> bytes of <paramref name="buffer"/> are the start of an
    /// unfinished packet from earlier reads, already decrypted; the <paramref name="length"/> bytes after them are new and
    /// are decrypted in place. Returns how many bytes of an unfinished packet are now at the front of the buffer
    /// (0 when the connection was closed for a protocol violation).
    /// </summary>
    internal int Process(ChtConnection connection, byte[] buffer, int kept, int length, PacketHandler handler)
    {
        var fresh = kept; // where the new bytes start
        var handshake = Handshake;
        if (handshake != null && !handshake.IsComplete)
        {
            // nothing is framed before the handshake is done, so nothing is kept yet (kept is 0)
            var used = handshake.Receive(connection, this, buffer.AsSpan(fresh, length));
            if (used < 0 || used > length)
                return Violation(connection, "server: the handshake was refused");
            if (!handshake.IsComplete || used == length || connection.Closing)
                return 0;
            // what follows the handshake in the same read is already under the new key (CO2.1 v2.48)
            fresh += used;
            length -= used;
        }

        Cipher?.Decrypt(buffer.AsSpan(fresh, length));

        // the kept part and the new bytes are back to back: frame them as one
        var data = buffer.AsSpan(fresh - kept, kept + length);
        while (!data.IsEmpty)
        {
            var status = Framer.TryGetPacketLength(data, out var size);
            if (status == OperationStatus.NeedMoreData)
            {
                if (data.Length >= MaxPacketSize)
                    return Violation(connection, "server: no packet header within " + MaxPacketSize + " bytes");
                return Keep(buffer, data);
            }
            if (status != OperationStatus.Done || size <= 0)
                return Violation(connection, "server: the client sent an invalid packet header");
            if (size > MaxPacketSize)
                return Violation(connection, "server: the client sent a packet of " + size + " bytes (limit " + MaxPacketSize + ")");
            if (size > data.Length)
                return Keep(buffer, data);
            handler(connection, data[..size]);
            if (!connection.Alive || connection.Closing)
                return PendingLength = 0; // kicked by that packet: the rest of the read doesn't count
            data = data[size..];
        }
        return PendingLength = 0;
    }

    private int Violation(ChtConnection connection, string why)
    {
        connection.Disconnect(DisconnectReason.ProtocolViolation, why);
        return PendingLength = 0;
    }

    // moves the start of a packet that is still arriving to the front of the receive buffer (it may already be there).
    // Span.CopyTo is safe when the two overlap
    private int Keep(byte[] buffer, ReadOnlySpan<byte> part)
    {
        part.CopyTo(buffer);
        return PendingLength = part.Length;
    }
}
