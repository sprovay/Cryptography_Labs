using System.Numerics;
using CryptographyLab1;

namespace CryptographyLab3;

internal static class RijndaelDemonstration
{
    private static readonly int[] Sizes = [16, 24, 32];
    private static readonly byte[] Moduli = [0x1B, 0x1D, 0x87];
    private static readonly CipherMode[] CipherModes = Enum.GetValues<CipherMode>();
    private static readonly PaddingMode[] PaddingModes = Enum.GetValues<PaddingMode>();

    internal static async Task RunAsync(string inputDirectory, string outputDirectory)
    {
        DemonstratePolynomials();
        VerifyReferenceVectors();
        await DemonstrateSequencesAsync();
        await DemonstrateFilesAsync(Path.GetFullPath(inputDirectory), Path.GetFullPath(outputDirectory));
    }

    private static void DemonstratePolynomials()
    {
        var service = new BinaryPolynomialService();
        const byte modulus = RijndaelCipher.StandardModulus;
        const byte reducible = 0x01;
        const int polynomial = 0x36;

        IReadOnlyList<byte> moduli = service.GetIrreducibleModuli();
        IReadOnlyList<BigInteger> factors = service.Factor(polynomial);
        byte sum = service.Add(0x57, 0x83);
        byte product = service.Multiply(0x57, 0x83, modulus);
        byte inverse = service.Inverse(0x53, modulus);
        if (moduli.Count != 30 || sum != 0xD4 || product != 0xC1 || inverse != 0xCA ||
            !factors.SequenceEqual(new BigInteger[] { 0x2, 0x3, 0x3, 0x7 }))
        {
            throw new InvalidOperationException("The GF(2^8) examples returned unexpected results.");
        }

        Console.WriteLine("GF(2^8) and binary polynomials");
        Console.WriteLine($"  0x57 + 0x83 = 0x{sum:X2}, 0x57 * 0x83 mod 0x11B = 0x{product:X2}");
        Console.WriteLine($"  The inverse of 0x53 mod 0x11B is 0x{inverse:X2}");
        Console.WriteLine($"  0x11B is irreducible: {service.IsIrreducible(modulus)}");
        Console.WriteLine($"  0x101 is irreducible: {service.IsIrreducible(reducible)}");
        Console.WriteLine($"  {moduli.Count} irreducible moduli: {string.Join(", ", moduli.Select(FormatModulus))}");
        Console.WriteLine($"  0x{polynomial:X} = {string.Join(" * ", factors.Select(factor => $"0x{factor:X}"))}");
        ExpectReducibleModulus("Multiply", () => service.Multiply(0x57, 0x83, reducible));
        ExpectReducibleModulus("Inverse", () => service.Inverse(0x53, reducible));
    }

    private static void ExpectReducibleModulus(string operation, Action action)
    {
        try
        {
            action();
        }
        catch (ArgumentException exception) when (exception.ParamName == "modulus")
        {
            Console.WriteLine($"  [OK] {operation} rejected a reducible modulus (0x101).");
            return;
        }

        throw new InvalidOperationException($"{operation} accepted a reducible modulus.");
    }

    private static void VerifyReferenceVectors()
    {
        byte[] source = Convert.FromHexString("3243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C8");
        byte[] key = Convert.FromHexString("2B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFE");
        // Gladman's development vectors in the order (block bits, key bits).
        (int BlockBits, int KeyBits, string Ciphertext)[] vectors =
        [
            (128, 128, "3925841D02DC09FBDC118597196A0B32"),
            (128, 192, "F9FB29AEFC384A250340D833B87EBC00"),
            (128, 256, "1A6E6C2C662E7DA6501FFB62BC9E93F3"),
            (192, 128, "B24D275489E82BB8F7375E0D5FCDB1F481757C538B65148A"),
            (192, 192, "725AE43B5F3161DE806A7C93E0BCA93C967EC1AE1B71E1CF"),
            (192, 256, "0EBACF199E3315C2E34B24FCC7C46EF4388AA475D66C194C"),
            (256, 128, "7D15479076B69A46FFB3B3BEAE97AD8313F622F67FEDB487DE9F06B9ED9C8F19"),
            (256, 192, "5D7101727BB25781BF6715B0E6955282B9610E23A43C2EB062699F0EBF5887B2"),
            (256, 256, "A49406115DFB30A40418AAFA4869B7C6A886FF31602A7DD19C889DC64F7E4E7A")
        ];

        foreach ((int blockBits, int keyBits, string ciphertext) in vectors)
        {
            var cipher = new RijndaelCipher(blockBits / 8);
            cipher.SetKey(key[..(keyBits / 8)]);
            byte[] plaintext = source[..cipher.BlockSize];
            byte[] expected = Convert.FromHexString(ciphertext);
            EnsureEqual(expected, cipher.EncryptBlock(plaintext), $"reference encryption {blockBits}/{keyBits}");
            EnsureEqual(plaintext, cipher.DecryptBlock(expected), $"reference decryption {blockBits}/{keyBits}");
        }

        Console.WriteLine($"\n[OK] {vectors.Length} Rijndael reference vectors for modulus 0x11B.");
    }

    private static async Task DemonstrateSequencesAsync()
    {
        var random = new Random(2026);
        Console.WriteLine("\nRijndael pseudorandom sequences");
        Console.WriteLine($"  Blocks and keys: 128/192/256 bits. Moduli: {string.Join(", ", Moduli.Select(FormatModulus))}.");
        Console.WriteLine($"  Padding: {string.Join(", ", PaddingModes)}.");

        foreach (CipherMode mode in CipherModes)
        {
            int verified = 0;
            foreach (PaddingMode padding in PaddingModes)
            foreach (int blockSize in Sizes)
            foreach (int keySize in Sizes)
            foreach (byte modulus in Moduli)
            {
                SymmetricCipherContext context = CreateContext(blockSize, keySize, modulus, mode, padding, random);
                int[] lengths = [0, 1, blockSize - 1, blockSize, blockSize + 1, 3 * blockSize + 5];
                foreach (int length in lengths)
                {
                    byte[] source = RandomBytes(length, random);
                    if (padding == PaddingMode.Zeros && length > 0 && source[^1] == 0)
                    {
                        source[^1] = (byte)random.Next(1, 256);
                    }

                    byte[] encrypted = await context.EncryptAsync(source);
                    byte[] decrypted = await context.DecryptAsync(encrypted);
                    EnsureEqual(source, decrypted, $"{mode}/{padding}, {blockSize * 8}/{keySize * 8}, {FormatModulus(modulus)}, {length} bytes");
                    verified++;
                }
            }

            Console.WriteLine($"  [OK] {mode,-11} {verified} round trips");
        }
    }

    private static async Task DemonstrateFilesAsync(string inputDirectory, string outputDirectory)
    {
        string[] inputFiles = Directory.GetFiles(inputDirectory);
        if (inputFiles.Length == 0)
        {
            throw new InvalidOperationException($"Input directory contains no files: {inputDirectory}");
        }

        Array.Sort(inputFiles, StringComparer.Ordinal);
        string encryptedDirectory = Path.Combine(outputDirectory, "encrypted");
        string decryptedDirectory = Path.Combine(outputDirectory, "decrypted");
        StringComparison pathComparison = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (Path.TrimEndingDirectorySeparator(inputDirectory).Equals(encryptedDirectory, pathComparison) ||
            Path.TrimEndingDirectorySeparator(inputDirectory).Equals(decryptedDirectory, pathComparison))
        {
            throw new ArgumentException("Use an input directory distinct from the generated output directories.", nameof(inputDirectory));
        }

        Directory.CreateDirectory(encryptedDirectory);
        Directory.CreateDirectory(decryptedDirectory);

        var random = new Random(2027);
        Console.WriteLine($"\nRijndael files from {inputDirectory}");
        for (int index = 0; index < inputFiles.Length; index++)
        {
            string inputPath = inputFiles[index];
            string name = Path.GetFileName(inputPath);
            byte[] original = await File.ReadAllBytesAsync(inputPath);
            CipherMode mode = CipherModes[index % CipherModes.Length];
            PaddingMode padding = PaddingModes[(index + 1) % PaddingModes.Length];
            if (padding == PaddingMode.Zeros && original.Length > 0 && original[^1] == 0)
            {
                padding = PaddingMode.Pkcs7;
            }

            int blockSize = Sizes[index % Sizes.Length];
            int keySize = Sizes[(index + 1) % Sizes.Length];
            byte modulus = Moduli[index % Moduli.Length];
            SymmetricCipherContext context = CreateContext(blockSize, keySize, modulus, mode, padding, random);
            string encryptedPath = Path.Combine(encryptedDirectory, name + ".rijndael");
            string decryptedPath = Path.Combine(decryptedDirectory, name);

            await context.EncryptAsync(inputPath, encryptedPath);
            await context.DecryptAsync(encryptedPath, decryptedPath);
            EnsureEqual(original, await File.ReadAllBytesAsync(decryptedPath), name);

            Console.WriteLine($"  [OK] {name,-28} {mode,-11} {padding,-8} " +
                $"{blockSize * 8}/{keySize * 8} bits  {FormatModulus(modulus)}  {original.Length,9} bytes");
        }

        Console.WriteLine($"\nEncrypted and decrypted files saved under {outputDirectory}");
    }

    private static SymmetricCipherContext CreateContext(
        int blockSize, int keySize, byte modulus, CipherMode mode, PaddingMode padding, Random random)
    {
        byte[] key = RandomBytes(keySize, random);
        byte[]? initializationVector = mode == CipherMode.Ecb ? null : RandomBytes(blockSize, random);
        object[] additionalParameters = [];
        if (mode == CipherMode.RandomDelta)
        {
            byte[] delta = RandomBytes(blockSize, random);
            delta[^1] |= 1;
            additionalParameters = [delta];
        }

        return new SymmetricCipherContext(
            new RijndaelCipher(blockSize, modulus), key, mode, padding, initializationVector, additionalParameters);
    }

    private static byte[] RandomBytes(int length, Random random)
    {
        var bytes = new byte[length];
        random.NextBytes(bytes);
        return bytes;
    }

    private static string FormatModulus(byte modulus) => $"0x{(0x100 | modulus):X3}";

    private static void EnsureEqual(byte[] expected, byte[] actual, string description)
    {
        if (!expected.AsSpan().SequenceEqual(actual))
        {
            throw new InvalidOperationException($"Verification failed for {description}.");
        }
    }
}
