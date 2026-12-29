using System.Net;
using System.Net.Security;
using System.Net.Sockets;

namespace CHT;

/// <summary>
/// A connection on a TLS port (CO2.1 v3.1.53): the same packets as on a plain port, inside TLS. The handshake is done
/// before this is made (see <c>ChtServer.SetUpSecure</c>). Everything else (the send queue, closing, the disconnect
/// event) is <see cref="ChtConnection"/>'s; only where the bytes are read from and written to differs.
/// </summary>
internal sealed class SecureConnection : ChtConnection
{
    private readonly SslStream _tls;

    internal SecureConnection(ChtServer server, Socket socket, SslStream tls, IPEndPoint remoteEndPoint)
        : base(server, socket, remoteEndPoint, socketReads: false)
    {
        _tls = tls;
    }

    public override bool Secure => true;

    private protected override void StartReading() => _ = Read();

    // reads until the client hangs up or the connection is closed. Closing the socket ends a read that is waiting,
    // and this loop then frees the TLS stream
    private async Task Read()
    {
        await Task.Yield(); // the server is still setting us up on this thread
        Exception? failure = null;
        try
        {
            var buffer = ReceiveBuffer;
            while (Alive)
            {
                var length = await _tls.ReadAsync(buffer.AsMemory()).ConfigureAwait(false);
                if (length <= 0 || !Received(length))
                    break;
            }
        }
        catch (Exception e)
        {
            failure = e;
        }
        finally
        {
            if (Alive) ReadFailed(failure);
            try { _tls.Dispose(); } catch (Exception) { }
        }
    }

    // the queueing is ChtConnection's (OutgoingQueue); only the write differs. TLS takes all of it in one call
    protected internal override ValueTask<int> SendCore(ReadOnlyMemory<byte> data)
    {
        var write = _tls.WriteAsync(data);
        if (!write.IsCompletedSuccessfully)
            return Finished(write, data.Length);
        write.GetAwaiter().GetResult();
        return new ValueTask<int>(data.Length);
    }

    private static async ValueTask<int> Finished(ValueTask write, int length)
    {
        await write.ConfigureAwait(false);
        return length;
    }
}
