using CryptographyLab1;
using NUnit.Framework;

namespace CryptographyLab3.Tests;

[TestFixture]
public class RijndaelContextTests
{
    [Test]
    public async Task Arrays_AreRestoredWithEveryModeAndPadding(
        [Values] CipherMode mode, [Values] PaddingMode padding)
    {
        var cipher = new RijndaelCipher(blockSize: 24, modulus: 0x1D);
        byte[]? iv = mode == CipherMode.Ecb ? null : new byte[cipher.BlockSize];
        object[] parameters = [];
        if (mode == CipherMode.RandomDelta)
        {
            var delta = new byte[cipher.BlockSize];
            delta[^1] = 3;
            parameters = [delta];
        }

        var context = new SymmetricCipherContext(cipher, new byte[32], mode, padding, iv, parameters);
        byte[] plaintext = Enumerable.Range(1, cipher.BlockSize + 1).Select(value => (byte)value).ToArray();

        byte[] ciphertext = await context.EncryptAsync(plaintext);
        byte[] decrypted = await context.DecryptAsync(ciphertext);

        Assert.That(ciphertext, Has.Length.EqualTo(2 * cipher.BlockSize));
        Assert.That(decrypted, Is.EqualTo(plaintext));
    }

    [Test]
    public async Task Files_AreRestoredByteForByteIncludingTrailingZero()
    {
        var directory = Directory.CreateTempSubdirectory("rijndael-tests-");
        try
        {
            string inputPath = Path.Combine(directory.FullName, "original.bin");
            string encryptedPath = Path.Combine(directory.FullName, "encrypted.bin");
            string outputPath = Path.Combine(directory.FullName, "restored.bin");
            byte[] plaintext = new byte[33];
            plaintext[0] = 0x80;
            plaintext[^2] = 0xFF;
            await File.WriteAllBytesAsync(inputPath, plaintext);

            var context = new SymmetricCipherContext(
                new RijndaelCipher(blockSize: 32, modulus: 0x87),
                new byte[24], CipherMode.Cbc, PaddingMode.Pkcs7, new byte[32]);
            await context.EncryptAsync(inputPath, encryptedPath);
            await context.DecryptAsync(encryptedPath, outputPath);

            Assert.That(new FileInfo(encryptedPath).Length, Is.EqualTo(64));
            Assert.That(await File.ReadAllBytesAsync(outputPath), Is.EqualTo(plaintext));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}
