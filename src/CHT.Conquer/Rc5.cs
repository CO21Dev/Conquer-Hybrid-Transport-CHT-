using System.Buffers.Binary;
using System.Numerics;

namespace CHT.Conquer;

/// <summary>
/// RC5-32/12/16: 32 bit words, 12 rounds, a 16 byte key. The 5065-era client encrypts the password field of its login
/// packet with it, under a key built into the client (<see cref="ConquerPassword"/> wraps that for you).
/// </summary>
/// <remarks>
/// <para>
/// Like the other Conquer ciphers, this is what the client speaks, not a choice. It keeps the password from being sent
/// as plain text and that's all: the key is the same in every client. Real protection is the TLS login port
/// (docs/SECURE-PORTS.md); inside TLS the field is still RC5, so the client needs no change there.
/// </para>
/// <para>
/// Built after the same cipher in Spirited's Comet and CO2.1's PasswordCryptography, and checked against the latter.
/// The key schedule is worked out once in the constructor and never changes, so one instance can be shared by every
/// thread. Blocks are 8 bytes, read as two little-endian words; spans of any other length are refused.
/// </para>
/// </remarks>
public sealed class Rc5
{
    private const int Rounds = 12;
    private const uint P32 = 0xB7E15163, Q32 = 0x9E3779B9; // the RC5 magic constants (from e and the golden ratio)
    private readonly uint[] _s = new uint[2 * (Rounds + 1)];

    /// <summary>Works out the key schedule for a 16 byte key.</summary>
    public Rc5(ReadOnlySpan<byte> key)
    {
        if (key.Length != 16) throw new ArgumentException("An RC5 key here is 16 bytes.", nameof(key));
        Span<uint> l = stackalloc uint[4];
        for (var i = 0; i < 4; i++)
            l[i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(i * 4)..]);
        _s[0] = P32;
        for (var i = 1; i < _s.Length; i++)
            _s[i] = _s[i - 1] + Q32;
        uint a = 0, b = 0;
        for (int k = 0, i = 0, j = 0; k < 3 * _s.Length; k++)
        {
            a = _s[i] = BitOperations.RotateLeft(_s[i] + a + b, 3);
            b = l[j] = BitOperations.RotateLeft(l[j] + a + b, (int)(a + b));
            i = (i + 1) % _s.Length;
            j = (j + 1) % 4;
        }
        l.Clear(); // the expanded key words aren't needed any more
    }

    /// <summary>Encrypts <paramref name="data"/> in place. Its length must be a multiple of 8.</summary>
    public void Encrypt(Span<byte> data)
    {
        CheckLength(data);
        var s = _s;
        for (; !data.IsEmpty; data = data[8..])
        {
            var a = BinaryPrimitives.ReadUInt32LittleEndian(data) + s[0];
            var b = BinaryPrimitives.ReadUInt32LittleEndian(data[4..]) + s[1];
            for (var i = 1; i <= Rounds; i++)
            {
                a = BitOperations.RotateLeft(a ^ b, (int)b) + s[2 * i];
                b = BitOperations.RotateLeft(b ^ a, (int)a) + s[2 * i + 1];
            }
            BinaryPrimitives.WriteUInt32LittleEndian(data, a);
            BinaryPrimitives.WriteUInt32LittleEndian(data[4..], b);
        }
    }

    /// <summary>Decrypts <paramref name="data"/> in place. Its length must be a multiple of 8.</summary>
    public void Decrypt(Span<byte> data)
    {
        CheckLength(data);
        var s = _s;
        for (; !data.IsEmpty; data = data[8..])
        {
            var a = BinaryPrimitives.ReadUInt32LittleEndian(data);
            var b = BinaryPrimitives.ReadUInt32LittleEndian(data[4..]);
            for (var i = Rounds; i >= 1; i--)
            {
                b = BitOperations.RotateRight(b - s[2 * i + 1], (int)a) ^ a;
                a = BitOperations.RotateRight(a - s[2 * i], (int)b) ^ b;
            }
            BinaryPrimitives.WriteUInt32LittleEndian(data, a - s[0]);
            BinaryPrimitives.WriteUInt32LittleEndian(data[4..], b - s[1]);
        }
    }

    private static void CheckLength(ReadOnlySpan<byte> data)
    {
        if (data.Length % 8 != 0) throw new ArgumentException("RC5 works on 8 byte blocks; the length must be a multiple of 8.", nameof(data));
    }
}

/// <summary>
/// The password field of the 5065-era login packet (1086, at offset 20): 16 bytes, RC5 under the client's built-in key, the
/// password padded with zero bytes.
/// </summary>
public static class ConquerPassword
{
    /// <summary>Bytes in the password field.</summary>
    public const int FieldLength = 16;

    /// <summary>The RC5 key built into the client.</summary>
    public static ReadOnlySpan<byte> ClientKey =>
    [
        0x3C, 0xDC, 0xFE, 0xE8, 0xC4, 0x54, 0xD6, 0x7E, 0x16, 0xA6, 0xF8, 0x1A, 0xE8, 0xD0, 0x38, 0xBE,
    ];

    private static readonly Rc5 Cipher = new(ClientKey);

    /// <summary>
    /// Reads the password out of the 16 byte field as the client sent it. The text stops at the first zero byte. The
    /// decrypted bytes are wiped before this returns; only the string is left.
    /// </summary>
    public static string Decrypt(ReadOnlySpan<byte> field)
    {
        if (field.Length != FieldLength) throw new ArgumentException("The password field is " + FieldLength + " bytes.", nameof(field));
        Span<byte> plain = stackalloc byte[FieldLength];
        field.CopyTo(plain);
        Cipher.Decrypt(plain);
        var end = plain.IndexOf((byte)0);
        var text = System.Text.Encoding.Latin1.GetString(end < 0 ? plain : plain[..end]);
        plain.Clear();
        return text;
    }

    /// <summary>
    /// Writes <paramref name="password"/> into a 16 byte field the way the client does (for test clients and bots).
    /// Throws when it is longer than 15 characters or has characters outside Latin-1.
    /// </summary>
    public static void Encrypt(string password, Span<byte> field)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (field.Length != FieldLength) throw new ArgumentException("The password field is " + FieldLength + " bytes.", nameof(field));
        if (password.Length >= FieldLength) throw new ArgumentException("A password is at most " + (FieldLength - 1) + " characters.", nameof(password));
        field.Clear();
        foreach (var c in password)
            if (c > 0xFF) throw new ArgumentException("The client can only send Latin-1 characters.", nameof(password));
        System.Text.Encoding.Latin1.GetBytes(password, field);
        Cipher.Encrypt(field);
    }
}
