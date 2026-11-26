using CryptographyLab1;

namespace CryptographyLab3;

public sealed class RijndaelCipher : ISymmetricCipher
{
    public const byte StandardModulus = 0x1B;

    private readonly IKeyExpansion _keyExpansion;
    private readonly RijndaelRoundTransformation _transformation;
    private byte[][]? _roundKeys;

    public RijndaelCipher(int blockSize = 16, byte modulus = StandardModulus)
    {
        _keyExpansion = new RijndaelKeyExpansion(blockSize, modulus);
        _transformation = new RijndaelRoundTransformation(blockSize, modulus);
    }

    public int BlockSize => _transformation.InputBlockSize;

    public void SetKey(byte[] key) => Volatile.Write(ref _roundKeys, _keyExpansion.ExpandKey(key));

    public byte[] EncryptBlock(byte[] inputBlock)
    {
        byte[][] roundKeys = GetRoundKeys();
        byte[] state = CopyBlock(inputBlock);
        RijndaelRoundTransformation.AddRoundKey(state, roundKeys[0]);
        for (int round = 1; round < roundKeys.Length - 1; round++)
        {
            _transformation.Encrypt(state, roundKeys[round], mixColumns: true);
        }

        _transformation.Encrypt(state, roundKeys[^1], mixColumns: false);
        return state;
    }

    public byte[] DecryptBlock(byte[] inputBlock)
    {
        byte[][] roundKeys = GetRoundKeys();
        byte[] state = CopyBlock(inputBlock);
        RijndaelRoundTransformation.AddRoundKey(state, roundKeys[^1]);
        for (int round = roundKeys.Length - 2; round > 0; round--)
        {
            _transformation.Decrypt(state, roundKeys[round], mixColumns: true);
        }

        _transformation.Decrypt(state, roundKeys[0], mixColumns: false);
        return state;
    }

    internal static int GetBlockColumnCount(int blockSize) => blockSize switch
    {
        16 or 24 or 32 => blockSize / 4,
        _ => throw new ArgumentOutOfRangeException(nameof(blockSize), "A Rijndael block must contain 16, 24, or 32 bytes.")
    };

    private byte[][] GetRoundKeys() => Volatile.Read(ref _roundKeys)
        ?? throw new InvalidOperationException("Set a key before processing Rijndael blocks.");

    private byte[] CopyBlock(byte[] inputBlock)
    {
        ArgumentNullException.ThrowIfNull(inputBlock);
        if (inputBlock.Length != BlockSize)
        {
            throw new ArgumentException("The input must match the configured block size.", nameof(inputBlock));
        }

        return inputBlock.ToArray();
    }
}
