namespace CHT;

/// <summary>
/// One connection's outgoing bytes: the batches waiting, in the order they were given, and the one loop that writes them
/// (CO2.1 v3.1.92). <see cref="ChtConnection"/> decides what may be sent (alive, not closing, under the backlog limit) and
/// keeps the counts; this only keeps the order and does the writing.
/// </summary>
/// <remarks>
/// <para>
/// There is never more than one write loop per connection, so batches never mix on the wire, and the bytes go out in
/// the order the cipher encrypted them (the connection encrypts and adds under its SendLock). When nothing is being
/// written, the loop starts on the caller's thread and runs until the socket makes it wait, then carries on from the
/// socket's completion. A write that is done at once carries straight on in the same loop, so however many batches
/// wait, no call nests inside the one before it.
/// </para>
/// <para>
/// A socket may take only part of a batch. The rest goes out next, before anything else: cutting it off would put the
/// client's cipher out of step for good.
/// </para>
/// <para>
/// This replaced a chain of BeginSend/EndSend callbacks with a state object per batch. <c>Socket.SendAsync</c> with a
/// <c>ReadOnlyMemory</c> reuses its operation inside the socket, so a send makes no garbage.
/// </para>
/// </remarks>
internal sealed class OutgoingQueue
{
    private readonly record struct Batch(byte[] Data, int Length, bool Pooled);

    private readonly ChtConnection _connection;
    private readonly object _gate = new();
    private readonly Queue<Batch> _waiting = new();
    private bool _writing; // only changed under _gate

    public OutgoingQueue(ChtConnection connection) => _connection = connection;

    /// <summary>Queues a batch and starts the write loop if it isn't running.</summary>
    public void Add(byte[] data, int length, bool pooled)
    {
        bool start;
        lock (_gate)
        {
            _waiting.Enqueue(new Batch(data, length, pooled));
            start = !_writing;
            _writing = true;
        }
        if (start)
            _ = Write();
    }

    private async Task Write()
    {
        while (true)
        {
            Batch batch;
            lock (_gate)
            {
                if (!_waiting.TryDequeue(out batch))
                {
                    _writing = false;
                    return;
                }
            }
            var sent = 0;
            try
            {
                // on a dead connection the waiting batches are only given up, one after the other
                while (sent < batch.Length && _connection.Alive)
                {
                    var left = batch.Length - sent;
                    var taken = await _connection.SendCore(new ReadOnlyMemory<byte>(batch.Data, sent, left)).ConfigureAwait(false);
                    if (taken > left)
                        throw new InvalidOperationException("the socket reported " + taken + " bytes sent with " + left + " left");
                    if (taken <= 0)
                    {
                        _connection.SendFailed(null); // a connection that takes nothing is gone
                        break;
                    }
                    sent += taken;
                    _connection.Sent(taken);
                }
            }
            catch (Exception e)
            {
                _connection.SendFailed(e);
            }
            _connection.BatchDone(batch.Data, batch.Length, sent, batch.Pooled);
        }
    }
}
