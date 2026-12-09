using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Numerics;
using System.Text;
using CryptographyLab1;
using CryptographyLab3;
using CryptographyLab4;

const string Message = "Сообщение после обмена Диффи–Хеллмана.";
const string PeerCommand = "dh-peer";
const int MaximumLimit = 100_000;

try
{
    switch (args)
    {
        case []:
        case ["dh"]:
            await RunAliceAsync();
            return 0;

        case [PeerCommand]:
            await RunBobAsync();
            return 0;

        case ["roots", ..] when args.Length <= 3:
            int limit = MaximumLimit;
            if (args.Length >= 2 &&
                (!int.TryParse(args[1], NumberStyles.None, CultureInfo.InvariantCulture, out limit) ||
                 limit < 2 || limit > MaximumLimit))
            {
                Console.Error.WriteLine($"The limit must be between 2 and {MaximumLimit}.");
                return 2;
            }

            WriteRoots(limit, args.Length == 3 ? args[2] : "answer.txt");
            return 0;

        case ["--help"]:
        case ["-h"]:
            PrintUsage(Console.Out);
            return 0;

        default:
            PrintUsage(Console.Error);
            return 2;
    }
}
catch (Exception exception) when (exception is IOException or ArgumentException or InvalidOperationException
    or InvalidDataException or FormatException or Win32Exception)
{
    Console.Error.WriteLine($"lab4: {exception.Message}");
    return 1;
}

static void PrintUsage(TextWriter output)
{
    output.WriteLine("Usage: lab4 [dh | roots [limit] [output-file]]");
    output.WriteLine("With no arguments, run the two-process Diffie–Hellman demo.");
    output.WriteLine($"The roots command defaults to limit {MaximumLimit} and answer.txt.");
}

static void WriteRoots(int limit, string outputFile)
{
    var service = new PrimitiveRootService();
    string outputPath = Path.GetFullPath(outputFile);
    long totalRoots = 0;
    using (var output = new StreamWriter(outputPath, append: false, new UTF8Encoding(false), bufferSize: 64 * 1024))
    {
        for (int modulus = 2; modulus <= limit; modulus++)
        {
            output.Write(modulus.ToString(CultureInfo.InvariantCulture));
            output.Write(':');
            bool hasRoots = false;
            foreach (BigInteger root in service.FindAll(modulus))
            {
                output.Write(' ');
                output.Write(root.ToString(CultureInfo.InvariantCulture));
                hasRoots = true;
                totalRoots++;
            }

            if (!hasRoots)
            {
                output.Write(" нет корней");
            }

            output.WriteLine();
        }
    }

    Console.WriteLine($"[OK] Found {totalRoots} roots for {limit - 1} checked moduli.");
    Console.WriteLine($"Results saved to {outputPath}");
}

static async Task RunAliceAsync()
{
    using Process bob = StartPeer();
    using StreamWriter toBob = bob.StandardInput;
    using StreamReader fromBob = bob.StandardOutput;
    Console.WriteLine($"Diffie–Hellman ffdhe2048, Alice PID {Environment.ProcessId}, Bob PID {bob.Id}");

    byte[] secret = await ExchangeAsync(fromBob, toBob);
    byte[] message = Encoding.UTF8.GetBytes(Message);
    foreach (var (name, cipher, key) in Ciphers(secret))
    {
        var iv = new byte[cipher.BlockSize];
        DiffieHellmanParticipant.FillRandomBytes(iv);
        var context = new SymmetricCipherContext(cipher, key, CipherMode.Cbc, PaddingMode.Pkcs7, iv);
        byte[] ciphertext = await context.EncryptAsync(message);

        await toBob.WriteLineAsync(Convert.ToHexString(iv));
        await toBob.WriteLineAsync(Convert.ToHexString(ciphertext));
        await toBob.FlushAsync();
        if (await fromBob.ReadLineAsync() != "OK")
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

static async Task RunBobAsync()
{
    byte[] secret = await ExchangeAsync(Console.In, Console.Out);
    byte[] message = Encoding.UTF8.GetBytes(Message);
    foreach (var (name, cipher, key) in Ciphers(secret))
    {
        byte[] iv = await ReadHexAsync(Console.In);
        byte[] ciphertext = await ReadHexAsync(Console.In);
        var context = new SymmetricCipherContext(cipher, key, CipherMode.Cbc, PaddingMode.Pkcs7, iv);
        byte[] plaintext = await context.DecryptAsync(ciphertext);
        if (!plaintext.AsSpan().SequenceEqual(message))
        {
            throw new InvalidDataException($"Bob recovered different bytes with {name}.");
        }

        await Console.Out.WriteLineAsync("OK");
        await Console.Out.FlushAsync();
    }
}

static async Task<byte[]> ExchangeAsync(TextReader input, TextWriter output)
{
    var participant = new DiffieHellmanParticipant();
    await output.WriteLineAsync(Convert.ToHexString(DiffieHellmanParticipant.EncodeValue(participant.PublicValue)));
    await output.FlushAsync();

    var peerValue = DiffieHellmanParticipant.DecodeValue(await ReadHexAsync(input));
    return DiffieHellmanParticipant.EncodeValue(participant.Agree(peerValue));
}

static (string Name, ISymmetricCipher Cipher, byte[] Key)[] Ciphers(byte[] secret) =>
[
    ("DES", new DesCipher(), secret[..8]),
    ("Rijndael-128", new RijndaelCipher(16), secret[8..24])
];

static async Task<byte[]> ReadHexAsync(TextReader input)
{
    string line = await input.ReadLineAsync()
        ?? throw new EndOfStreamException("The peer closed the pipe before sending a message.");
    return Convert.FromHexString(line);
}

static Process StartPeer()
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
        startInfo.ArgumentList.Add(typeof(Program).Assembly.Location);
    }

    startInfo.ArgumentList.Add(PeerCommand);
    return Process.Start(startInfo) ?? throw new InvalidOperationException("Could not start Bob.");
}
