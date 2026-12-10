using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Numerics;
using System.Text;
using CryptographyLab1;
using CryptographyLab3;

using CryptographyLab4;

const string Usage = "Usage: lab4 [dh]";

try
{
    switch (args)
    {
        case []:
        case ["dh"]:
            await DiffieHellmanDemo.RunAliceAsync();
            return 0;

        case [DiffieHellmanDemo.BobCommand]:
            await DiffieHellmanDemo.RunBobAsync();
            return 0;

        case ["--help"]:
        case ["-h"]:
            Console.WriteLine(Usage);
            return 0;

        default:
            Console.Error.WriteLine(Usage);
            return 2;
    }
}
catch (Exception exception) when (exception is IOException or ArgumentException or InvalidOperationException
    or InvalidDataException or FormatException or Win32Exception)
{
    Console.Error.WriteLine($"lab4: {exception.Message}");
    return 1;
}

internal static class DiffieHellmanDemo
{
    internal const string BobCommand = "dh-peer";
    private const string Message = "Сообщение после обмена Диффи–Хеллмана.";

    internal static async Task RunAliceAsync()
    {
        using Process bob = StartBob();
        using StreamWriter toBob = bob.StandardInput;
        using StreamReader fromBob = bob.StandardOutput;
        toBob.AutoFlush = true;

        Console.WriteLine($"Diffie–Hellman p = {DiffieHellmanParticipant.Modulus}, g = {DiffieHellmanParticipant.Generator}");
        Console.WriteLine($"Alice PID {Environment.ProcessId}, Bob PID {bob.Id}");

        BigInteger secret = Exchange(fromBob, toBob);
        byte[] message = Encoding.UTF8.GetBytes(Message);
        foreach (var (name, cipher, key) in CreateCiphers(secret))
        {
            var iv = new byte[cipher.BlockSize];
            Random.Shared.NextBytes(iv);
            var context = new SymmetricCipherContext(cipher, key, CipherMode.Cbc, PaddingMode.Pkcs7, iv);
            byte[] ciphertext = await context.EncryptAsync(message);

            toBob.WriteLine(Convert.ToHexString(iv));
            toBob.WriteLine(Convert.ToHexString(ciphertext));
            if (fromBob.ReadLine() != "OK")
            {
                throw new InvalidDataException($"Bob did not confirm decryption with {name}.");
            }

            Console.WriteLine($"  [OK] {name} CBC/PKCS#7");
        }

        await bob.WaitForExitAsync();
        if (bob.ExitCode != 0)
        {
            throw new InvalidOperationException($"Bob exited with code {bob.ExitCode}.");
        }

        Console.WriteLine($"  Bob recovered: {Message}");
    }

    internal static async Task RunBobAsync()
    {
        BigInteger secret = Exchange(Console.In, Console.Out);
        byte[] message = Encoding.UTF8.GetBytes(Message);
        foreach (var (name, cipher, key) in CreateCiphers(secret))
        {
            byte[] iv = Convert.FromHexString(ReadLine(Console.In));
            byte[] ciphertext = Convert.FromHexString(ReadLine(Console.In));
            var context = new SymmetricCipherContext(cipher, key, CipherMode.Cbc, PaddingMode.Pkcs7, iv);
            byte[] plaintext = await context.DecryptAsync(ciphertext);
            if (!plaintext.AsSpan().SequenceEqual(message))
            {
                throw new InvalidDataException($"Bob recovered different bytes with {name}.");
            }

            Console.WriteLine("OK");
            Console.Out.Flush();
        }
    }

    private static BigInteger Exchange(TextReader input, TextWriter output)
    {
        var participant = new DiffieHellmanParticipant();
        output.WriteLine(participant.PublicValue.ToString(CultureInfo.InvariantCulture));
        output.Flush();

        var peerValue = BigInteger.Parse(ReadLine(input), NumberStyles.None, CultureInfo.InvariantCulture);
        return participant.Agree(peerValue);
    }

    private static (string Name, ISymmetricCipher Cipher, byte[] Key)[] CreateCiphers(BigInteger secret)
    {
        var desKey = new byte[8];
        desKey[0] = (byte)(secret << 1);
        var rijndaelKey = new byte[16];
        rijndaelKey[0] = (byte)secret;

        return
        [
            ("DES", new DesCipher(), desKey),
            ("Rijndael-128", new RijndaelCipher(16), rijndaelKey)
        ];
    }

    private static string ReadLine(TextReader input) =>
        input.ReadLine() ?? throw new EndOfStreamException("The peer closed the pipe before sending a message.");

    private static Process StartBob()
    {
        string executable = Environment.ProcessPath
            ?? throw new InvalidOperationException("The current executable path is unavailable.");
        var startInfo = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true
        };

        if (Path.GetFileNameWithoutExtension(executable).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
        {
            startInfo.ArgumentList.Add(typeof(DiffieHellmanDemo).Assembly.Location);
        }

        startInfo.ArgumentList.Add(BobCommand);
        return Process.Start(startInfo) ?? throw new InvalidOperationException("Could not start Bob.");
    }
}
