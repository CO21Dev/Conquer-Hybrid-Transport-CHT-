using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace CHT.Conquer;

/// <summary>
/// Blowfish in CFB64 mode: the game port cipher of the Blowfish patches (5017 and up), both with the fixed starting key
/// and with the shared key the exchange agrees on. Gives exactly the bytes of OpenSSL's BF_set_key + BF_cfb64_encrypt.
/// </summary>
/// <remarks>
/// <para>
/// Why Blowfish at all: the client decides. Conquer.exe speaks Blowfish CFB64 on the game port and nothing else, so a
/// server for these patches has to as well. It keeps the client and server in step; it is not what protects logins.
/// </para>
/// <para>
/// How it's built (CO2.1 v3.1.29): pure C#, in place, no arrays made per call and no native OpenSSL. Bytes are worked in
/// three steps: the bytes that finish the 8 byte block the last call left open, then whole blocks 8 at a time with the
/// running cipher block kept in two registers, then the bytes that start a new block. The block function reads the key
/// tables through references instead of array indexes, because every index is in range by construction and the 82
/// bounds checks per block were pure cost. Measured in CO2.1: encrypting about 20% faster and decrypting 60 to 100%
/// faster than the byte-at-a-time loop it replaced, with the same output.
/// </para>
/// <para>
/// Encrypt and decrypt each keep their own IV and position, so the stream carries on however the bytes are split
/// across calls. A new key restarts both positions but keeps the IVs. Not thread safe, and doesn't need to be: CHT
/// only decrypts on the connection's receive path (one read at a time) and only encrypts under its SendLock.
/// </para>
/// </remarks>
public sealed class BlowfishCfb64 : IStreamCipher
{
    private readonly uint[] _p = new uint[18];
    private readonly uint[] _s = new uint[1024];
    private readonly byte[] _encIv = new byte[8], _decIv = new byte[8];
    private int _encNum, _decNum;

    /// <summary>The encrypt IV. Setting it copies the 8 bytes.</summary>
    public byte[] EncryptIV
    {
        get => _encIv;
        set => Buffer.BlockCopy(value, 0, _encIv, 0, 8);
    }

    /// <summary>The decrypt IV. Setting it copies the 8 bytes.</summary>
    public byte[] DecryptIV
    {
        get => _decIv;
        set => Buffer.BlockCopy(value, 0, _decIv, 0, 8);
    }

    /// <summary>Sets the key (OpenSSL BF_set_key: at most the first 72 bytes are used) and restarts both positions.</summary>
    public void SetKey(byte[] key)
    {
        if (key == null || key.Length == 0)
            throw new ArgumentException("Blowfish key is empty", nameof(key));
        var len = Math.Min(key.Length, 72);
        Array.Copy(InitialP, _p, 18);
        Array.Copy(InitialS, _s, 1024);
        var j = 0;
        for (var i = 0; i < 18; i++)
        {
            uint d = 0;
            for (var k = 0; k < 4; k++)
            {
                d = (d << 8) | key[j];
                if (++j >= len) j = 0;
            }
            _p[i] ^= d;
        }
        uint l = 0, r = 0;
        for (var i = 0; i < 18; i += 2)
        {
            EncryptBlock(ref l, ref r);
            _p[i] = l;
            _p[i + 1] = r;
        }
        for (var i = 0; i < 1024; i += 2)
        {
            EncryptBlock(ref l, ref r);
            _s[i] = l;
            _s[i + 1] = r;
        }
        _encNum = _decNum = 0;
    }

    /// <summary>Encrypts one 64-bit block (big endian halves, as OpenSSL).</summary>
    public void EncryptBlock(ref uint left, ref uint right)
    {
        // every index below is in range by construction (0 to 17, or a byte plus the start of one of the four
        // 256-entry tables), so reading through references skips bounds checks the JIT can't prove away
        ref var p = ref MemoryMarshal.GetArrayDataReference(_p);
        ref var s = ref MemoryMarshal.GetArrayDataReference(_s);
        uint l = left, r = right;
        for (nuint i = 0; i < 16; i += 2)
        {
            l ^= Unsafe.Add(ref p, i);
            r ^= Mix(ref s, l) ^ Unsafe.Add(ref p, i + 1);
            l ^= Mix(ref s, r);
        }
        left = r ^ Unsafe.Add(ref p, 17);
        right = l ^ Unsafe.Add(ref p, 16);
    }

    // the Blowfish round function: one lookup in each of the four tables
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint Mix(ref uint s, uint x) =>
        ((Unsafe.Add(ref s, (nuint)(x >> 24)) + Unsafe.Add(ref s, 256 + (nuint)(byte)(x >> 16)))
         ^ Unsafe.Add(ref s, 512 + (nuint)(byte)(x >> 8))) + Unsafe.Add(ref s, 768 + (nuint)(byte)x);

    // runs the IV through the block function: the next 8 bytes of key stream
    private void EncryptIv(byte[] iv)
    {
        var l = BinaryPrimitives.ReadUInt32BigEndian(iv);
        var r = BinaryPrimitives.ReadUInt32BigEndian(iv.AsSpan(4));
        EncryptBlock(ref l, ref r);
        BinaryPrimitives.WriteUInt32BigEndian(iv, l);
        BinaryPrimitives.WriteUInt32BigEndian(iv.AsSpan(4), r);
    }

    /// <inheritdoc />
    public void Encrypt(Span<byte> data)
    {
        var iv = _encIv;
        var n = _encNum;
        // 1. finish the block the last call left open
        for (; n != 0 && !data.IsEmpty; data = data[1..], n = (n + 1) & 7)
            iv[n] = data[0] ^= iv[n];
        // 2. whole blocks, the running cipher block in two registers, written back to the IV once at the end
        if (data.Length >= 8)
        {
            var l = BinaryPrimitives.ReadUInt32BigEndian(iv);
            var r = BinaryPrimitives.ReadUInt32BigEndian(iv.AsSpan(4));
            do
            {
                EncryptBlock(ref l, ref r);
                var block = BinaryPrimitives.ReadUInt64BigEndian(data) ^ ((ulong)l << 32 | r);
                BinaryPrimitives.WriteUInt64BigEndian(data, block);
                l = (uint)(block >> 32);
                r = (uint)block;
                data = data[8..];
            } while (data.Length >= 8);
            BinaryPrimitives.WriteUInt32BigEndian(iv, l);
            BinaryPrimitives.WriteUInt32BigEndian(iv.AsSpan(4), r);
        }
        // 3. the bytes that open a new block
        if (!data.IsEmpty)
        {
            if (n == 0) EncryptIv(iv);
            for (; !data.IsEmpty; data = data[1..], n++)
                iv[n] = data[0] ^= iv[n];
        }
        _encNum = n;
    }

    /// <inheritdoc />
    public void Decrypt(Span<byte> data)
    {
        var iv = _decIv;
        var n = _decNum;
        // the same three steps as Encrypt; in CFB the IV takes the cipher text, which here is the input
        for (; n != 0 && !data.IsEmpty; data = data[1..], n = (n + 1) & 7)
        {
            var c = data[0];
            data[0] = (byte)(c ^ iv[n]);
            iv[n] = c;
        }
        if (data.Length >= 8)
        {
            var l = BinaryPrimitives.ReadUInt32BigEndian(iv);
            var r = BinaryPrimitives.ReadUInt32BigEndian(iv.AsSpan(4));
            do
            {
                EncryptBlock(ref l, ref r);
                var block = BinaryPrimitives.ReadUInt64BigEndian(data);
                BinaryPrimitives.WriteUInt64BigEndian(data, block ^ ((ulong)l << 32 | r));
                l = (uint)(block >> 32);
                r = (uint)block;
                data = data[8..];
            } while (data.Length >= 8);
            BinaryPrimitives.WriteUInt32BigEndian(iv, l);
            BinaryPrimitives.WriteUInt32BigEndian(iv.AsSpan(4), r);
        }
        if (!data.IsEmpty)
        {
            if (n == 0) EncryptIv(iv);
            for (; !data.IsEmpty; data = data[1..], n++)
            {
                var c = data[0];
                data[0] = (byte)(c ^ iv[n]);
                iv[n] = c;
            }
        }
        _decNum = n;
    }

#region Start values (the hex digits of pi, worked out once at start-up)
    private static readonly uint[] InitialP, InitialS;

    static BlowfishCfb64()
    {
        var words = PiWords(18 + 1024);
        InitialP = new uint[18];
        InitialS = new uint[1024];
        Array.Copy(words, 0, InitialP, 0, 18);
        Array.Copy(words, 18, InitialS, 0, 1024);
        //First and last start values from the Blowfish specification.
        if (InitialP[0] != 0x243F6A88 || InitialP[17] != 0x8979FB1B || InitialS[1023] != 0x3AC372E6)
            throw new InvalidOperationException("Blowfish start tables are wrong");
        //Published Blowfish test vector: key of eight zero bytes, block of zeros.
        var test = new BlowfishCfb64();
        test.SetKey(new byte[8]);
        uint l = 0, r = 0;
        test.EncryptBlock(ref l, ref r);
        if (l != 0x4EF99745 || r != 0x6198DD78)
            throw new InvalidOperationException("Blowfish self test failed");
    }

    //The fraction of pi in 32-bit words, by Machin's formula: pi = 16 atan(1/5) - 4 atan(1/239).
    private static uint[] PiWords(int count)
    {
        var bits = count * 32 + 64;
        var one = BigInteger.One << bits;
        var pi = 16 * ArcTanInverse(5, one) - 4 * ArcTanInverse(239, one);
        var fraction = (pi >> 64) & ((BigInteger.One << (count * 32)) - 1);
        var words = new uint[count];
        for (var i = count - 1; i >= 0; i--)
        {
            words[i] = (uint)(fraction & 0xFFFFFFFF);
            fraction >>= 32;
        }
        return words;
    }

    private static BigInteger ArcTanInverse(int x, BigInteger one)
    {
        BigInteger x2 = x * x, power = one / x, sum = power;
        var sign = -1;
        for (var n = 3; !power.IsZero; n += 2)
        {
            power /= x2;
            sum += sign * (power / n);
            sign = -sign;
        }
        return sum;
    }
    #endregion
}
