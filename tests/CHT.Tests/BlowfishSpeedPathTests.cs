using CHT.Conquer;
using Xunit;

namespace CHT.Tests;

/// <summary>
/// The whole-block path of <see cref="BlowfishCfb64"/> against the plain byte-at-a-time CFB64 loop it replaced, with
/// random keys, IVs and split points. Both must give the same bytes, call for call.
/// </summary>
public class BlowfishSpeedPathTests
{
    [Fact]
    public void Whole_block_path_matches_byte_at_a_time_cfb64()
    {
        var rnd = new Random(11);
        for (var round = 0; round < 200; round++)
        {
            var key = new byte[rnd.Next(1, 80)]; rnd.NextBytes(key);
            var encIv = new byte[8]; rnd.NextBytes(encIv);
            var decIv = new byte[8]; rnd.NextBytes(decIv);
            var fast = new BlowfishCfb64(); fast.SetKey(key); fast.EncryptIV = encIv; fast.DecryptIV = decIv;
            var slow = new ByteAtATime(fast, encIv, decIv);

            var data = new byte[rnd.Next(0, 600)]; rnd.NextBytes(data);
            var a = (byte[])data.Clone();
            var b = (byte[])data.Clone();
            var decrypt = round % 2 == 1;
            for (var at = 0; at < data.Length;)
            {
                var n = Math.Min(rnd.Next(0, 40), data.Length - at);
                if (decrypt) { fast.Decrypt(a.AsSpan(at, n)); slow.Decrypt(b.AsSpan(at, n)); }
                else { fast.Encrypt(a.AsSpan(at, n)); slow.Encrypt(b.AsSpan(at, n)); }
                at += n;
            }
            Assert.Equal(b, a);
            Assert.Equal(slow.EncIv, fast.EncryptIV);
            Assert.Equal(slow.DecIv, fast.DecryptIV);
        }
    }

    // the CFB64 loop CHT 2.0 shipped, one byte at a time, using the block function of the cipher under test
    // (that one is checked separately against the published Blowfish test vector)
    private sealed class ByteAtATime(BlowfishCfb64 blocks, byte[] encIv, byte[] decIv)
    {
        public readonly byte[] EncIv = (byte[])encIv.Clone(), DecIv = (byte[])decIv.Clone();
        private int _encNum, _decNum;

        public void Encrypt(Span<byte> data)
        {
            for (var i = 0; i < data.Length; i++)
            {
                if (_encNum == 0) Next(EncIv);
                var c = (byte)(data[i] ^ EncIv[_encNum]);
                EncIv[_encNum] = c;
                data[i] = c;
                _encNum = (_encNum + 1) & 7;
            }
        }

        public void Decrypt(Span<byte> data)
        {
            for (var i = 0; i < data.Length; i++)
            {
                if (_decNum == 0) Next(DecIv);
                var c = data[i];
                data[i] = (byte)(c ^ DecIv[_decNum]);
                DecIv[_decNum] = c;
                _decNum = (_decNum + 1) & 7;
            }
        }

        private void Next(byte[] iv)
        {
            uint l = (uint)(iv[0] << 24 | iv[1] << 16 | iv[2] << 8 | iv[3]);
            uint r = (uint)(iv[4] << 24 | iv[5] << 16 | iv[6] << 8 | iv[7]);
            blocks.EncryptBlock(ref l, ref r);
            iv[0] = (byte)(l >> 24); iv[1] = (byte)(l >> 16); iv[2] = (byte)(l >> 8); iv[3] = (byte)l;
            iv[4] = (byte)(r >> 24); iv[5] = (byte)(r >> 16); iv[6] = (byte)(r >> 8); iv[7] = (byte)r;
        }
    }
}
