# Secure ports (TLS)

The Conquer ciphers keep the client and server in step; they don't protect anything. The login port's XOR key and
the game port's starting Blowfish key are the same in every client, and nothing tells the client which server it
reached, so anyone between a player and your server can read the login or pose as the server.

A secure port puts the same packets inside TLS, and the client accepts only your server's key. This is how CO2.1 does
it since v3.1.53. You run it **beside** the plain ports: old clients keep working on the plain ports, updated clients
use the secure ones, and once everyone has updated you close the plain ones with `RefuseNew`.

## Server side

```csharp
var key = ChtServerKey.LoadOrCreate(AppContext.BaseDirectory); // makes server_tls.pfx and server_tls_pin.txt once

var secureLogin = new ChtServer(new ChtServerOptions
{
    Name = "Login (secure)",
    EndPoint = new IPEndPoint(IPAddress.Any, 9965),
    Certificate = key,
});
secureLogin.PipelineFactory = ConquerPipelines.SecureLogin; // no XOR cipher inside TLS

var secureGame = new ChtServer(new ChtServerOptions
{
    Name = "Game (secure)",
    EndPoint = new IPEndPoint(IPAddress.Any, 5817),
    Certificate = key,
});
secureGame.PipelineFactory = c => ConquerPipelines.SecureGame(c); // no key exchange, no Blowfish
```

Everything else is the same as a plain port: `OnConnect`, `OnPacket`, `Send`, `DisconnectAfterSend`, the limits.
`connection.Secure` tells you which kind a connection is. Your login reply should hand a secure client the secure
game port.

When every client has updated, set `RefuseNew = true` on the plain login and game servers. New connections there are
closed at once; players already online stay.

## The key file

- `server_tls.pfx` is made on first start. **Back it up and never share it.** Whoever has it can pose as your server.
  If it is lost or replaced, updated clients refuse to connect. Copy it along when you move the server to a new folder.
  `.gitignore` here leaves `*.pfx` out; do the same in your own repository.
- `server_tls_pin.txt` holds the pin: base64 of SHA-256 over the key's SubjectPublicKeyInfo, 44 characters. It is not
  secret. It goes into the client.
- The key is ECDSA P-256, self-signed, valid for 50 years. No certificate authority, domain name or renewal is
  involved: the client trusts this one key and nothing else.

## Client side (for whoever builds the client or launcher)

- TLS 1.2 or 1.3, server certificate only.
- In `RemoteCertificateValidationCallback`, accept the server only when the pin of
  `certificate.PublicKey.ExportSubjectPublicKeyInfo()` is in the client's list. Ignore chain, name and date errors:
  the pin is the whole check. Allow more than one pin so you can change keys later.
- Keep the pin list in a file that only an installer or a signed release can change, never in downloaded game data.
- If a pin is set, use **only** TLS: no falling back to the plain ports, whatever fails. Show an error instead.
- Inside the tunnel:
  - **Login:** the same packets as the plain login port, without the XOR cipher. The client speaks first.
  - **Game:** no key exchange and no Blowfish. Right after the TLS handshake the client does what it would do once
    keys are agreed (sends its login token packet). Framing and the `TQClient`/`TQServer` seals don't change.

## Settings

| Option | Default | Meaning |
| --- | --- | --- |
| `Certificate` | null | Set it to make the port a TLS port. Needs the private key. |
| `TlsHandshakeTimeout` | 15 s | A connection that hasn't finished the handshake by then is closed. |

The handshake waits without holding a thread, and a connection counts toward its address's `MaxOpenPerIp` from before
the handshake, so one address can't pile up half-open handshakes.

## Tested

The tests log in over TLS with the pin check, run the game pipeline inside TLS, refuse a client with another pin,
close a plain client and a silent one on the TLS port, send a kick message before hanging up, and check `RefuseNew`.
Not yet tried with a real 5065 client: that needs the client side above built into it.
