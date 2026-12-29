using CHT.Conquer;
using Xunit;

namespace CHT.Tests;

public class PasswordTests
{
    // vectors from CO2.1's PasswordCryptography (the RC5 the live server decrypts 5065 logins with)
    [Fact]
    public void Matches_the_server_rc5_byte_for_byte()
    {
        var field = new byte[16];
        ConquerPassword.Encrypt("hunter2-Pass99", field);
        Assert.Equal(Convert.FromHexString("8525CD08201B03301625F642B3471599"), field);

        var zeros = new byte[16];
        new Rc5(ConquerPassword.ClientKey).Encrypt(zeros);
        Assert.Equal(Convert.FromHexString("0DA6084DF367EB730DA6084DF367EB73"), zeros);
    }

    [Fact]
    public void Reads_back_what_the_client_wrote()
    {
        Assert.Equal("hunter2-Pass99", ConquerPassword.Decrypt(Convert.FromHexString("8525CD08201B03301625F642B3471599")));
        var field = new byte[16];
        foreach (var pw in new[] { "", "a", "123456789012345", "ÿé-Latin1" })
        {
            ConquerPassword.Encrypt(pw, field);
            Assert.Equal(pw, ConquerPassword.Decrypt(field));
        }
    }

    [Fact]
    public void Refuses_what_the_client_cannot_send()
    {
        var field = new byte[16];
        Assert.Throws<ArgumentException>(() => ConquerPassword.Encrypt("1234567890123456", field)); // no room for the end
        Assert.Throws<ArgumentException>(() => ConquerPassword.Encrypt("пароль", field));
        Assert.Throws<ArgumentException>(() => ConquerPassword.Decrypt(new byte[15]));
        Assert.Throws<ArgumentException>(() => new Rc5(new byte[8]));
        Assert.Throws<ArgumentException>(() => new Rc5(ConquerPassword.ClientKey).Decrypt(new byte[12]));
    }

    [Fact]
    public void One_instance_is_safe_on_many_threads()
    {
        var expected = Convert.FromHexString("8525CD08201B03301625F642B3471599");
        Parallel.For(0, 20000, _ => Assert.Equal("hunter2-Pass99", ConquerPassword.Decrypt(expected)));
    }
}
