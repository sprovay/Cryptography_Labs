using CryptographyLab1;

namespace CryptographyLab3;

public sealed class RijndaelKeyExpansion : IKeyExpansion
{
    private const int WordSize = 4;

    private readonly int _columns;
    private readonly RijndaelField _field;

    public RijndaelKeyExpansion(int blockSize, byte modulus = RijndaelCipher.StandardModulus)
    {
        _columns = RijndaelCipher.GetBlockColumnCount(blockSize);
        _field = RijndaelField.ForModulus(modulus);
    }

    public byte[][] ExpandKey(byte[] inputKey)
    {
        ArgumentNullException.ThrowIfNull(inputKey);
        if (inputKey.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException("A Rijndael key must contain 16, 24, or 32 bytes.", nameof(inputKey));
        }

        int keyWords = inputKey.Length / WordSize;
        int roundCount = Math.Max(_columns, keyWords) + 6;
        int wordCount = _columns * (roundCount + 1);
        var schedule = new byte[wordCount * WordSize];
        inputKey.CopyTo(schedule, 0);

        byte roundConstant = 1;
        byte[] substitution = _field.GetSubstitution(inverse: false);
        Span<byte> word = stackalloc byte[WordSize];
        for (int index = keyWords; index < wordCount; index++)
        {
            schedule.AsSpan((index - 1) * WordSize, WordSize).CopyTo(word);
            int positionInKey = index % keyWords;
            if (positionInKey == 0)
            {
                byte first = word[0];
                word[0] = RijndaelField.Add(substitution[word[1]], roundConstant);
                word[1] = substitution[word[2]];
                word[2] = substitution[word[3]];
                word[3] = substitution[first];
                roundConstant = _field.Multiply(roundConstant, 2);
            }
            else if (keyWords == 8 && positionInKey == 4)
            {
                for (int offset = 0; offset < word.Length; offset++)
                {
                    word[offset] = substitution[word[offset]];
                }
            }

            int sourceOffset = (index - keyWords) * WordSize;
            int destinationOffset = index * WordSize;
            for (int offset = 0; offset < word.Length; offset++)
            {
                schedule[destinationOffset + offset] = RijndaelField.Add(schedule[sourceOffset + offset], word[offset]);
            }
        }

        int blockSize = _columns * WordSize;
        var roundKeys = new byte[roundCount + 1][];
        for (int round = 0; round < roundKeys.Length; round++)
        {
            roundKeys[round] = schedule.AsSpan(round * blockSize, blockSize).ToArray();
        }

        return roundKeys;
    }
}
