using Xunit;

namespace CHT.Tests;

public class ReceiveBufferTests
{
    // the receive buffer lives on the pinned object heap (generation 2 by GC.GetGeneration, and never moved), so
    // reads that wait for a long time don't fragment the normal heap
    [Fact]
    public void Receive_buffer_is_on_the_pinned_heap()
    {
        using var server = TestKit.NewServer();
        ChtConnection? seen = null;
        server.OnConnect = c => seen = c;
        server.Start();
        using var s = TestKit.Connect(server);
        TestKit.WaitFor(() => seen != null);
        var buffer = seen!.ReceiveBufferForTests;
        Assert.Equal(server.Options.ReceiveBufferSize, buffer.Length);
        var before = GC.GetGeneration(buffer);
        GC.Collect(0);
        Assert.Equal(2, before); // the pinned object heap reports as generation 2 from the start
        Assert.Equal(2, GC.GetGeneration(buffer));
    }
}
