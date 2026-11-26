using CryptographyLab1;

namespace CryptographyLab3;

public sealed class RijndaelRoundTransformation : IEncryptionTransformation
{
    private readonly int _columns;
    private readonly RijndaelField _field;

    public RijndaelRoundTransformation(int blockSize, byte modulus = RijndaelCipher.StandardModulus)
    {
        _columns = RijndaelCipher.GetBlockColumnCount(blockSize);
        InputBlockSize = blockSize;
        _field = RijndaelField.ForModulus(modulus);
    }

    public int InputBlockSize { get; }

    public byte[] Transform(byte[] inputBlock, byte[] roundKey)
    {
        ArgumentNullException.ThrowIfNull(inputBlock);
        ArgumentNullException.ThrowIfNull(roundKey);
        if (inputBlock.Length != InputBlockSize)
        {
            throw new ArgumentException("The input must match the configured block size.", nameof(inputBlock));
        }

        if (roundKey.Length != InputBlockSize)
        {
            throw new ArgumentException("The round key must match the configured block size.", nameof(roundKey));
        }

        byte[] state = inputBlock.ToArray();
        Encrypt(state, roundKey, mixColumns: true);
        return state;
    }

    internal void Encrypt(Span<byte> state, ReadOnlySpan<byte> roundKey, bool mixColumns)
    {
        Substitute(state, inverse: false);
        ShiftRows(state, inverse: false);
        if (mixColumns)
        {
            MixColumns(state, inverse: false);
        }

        AddRoundKey(state, roundKey);
    }

    internal void Decrypt(Span<byte> state, ReadOnlySpan<byte> roundKey, bool mixColumns)
    {
        ShiftRows(state, inverse: true);
        Substitute(state, inverse: true);
        AddRoundKey(state, roundKey);
        if (mixColumns)
        {
            MixColumns(state, inverse: true);
        }
    }

    internal static void AddRoundKey(Span<byte> state, ReadOnlySpan<byte> roundKey)
    {
        for (int index = 0; index < state.Length; index++)
        {
            state[index] = RijndaelField.Add(state[index], roundKey[index]);
        }
    }

    private void Substitute(Span<byte> state, bool inverse)
    {
        byte[] substitution = _field.GetSubstitution(inverse);
        for (int index = 0; index < state.Length; index++)
        {
            state[index] = substitution[state[index]];
        }
    }

    private void ShiftRows(Span<byte> state, bool inverse)
    {
        ReadOnlySpan<int> shifts = _columns == 8 ? [0, 1, 3, 4] : [0, 1, 2, 3];
        Span<byte> original = stackalloc byte[32];
        state.CopyTo(original);
        for (int row = 1; row < shifts.Length; row++)
        {
            int shift = inverse ? _columns - shifts[row] : shifts[row];
            for (int column = 0; column < _columns; column++)
            {
                int sourceColumn = column + shift;
                if (sourceColumn >= _columns)
                {
                    sourceColumn -= _columns;
                }

                state[column * 4 + row] = original[sourceColumn * 4 + row];
            }
        }
    }

    private void MixColumns(Span<byte> state, bool inverse)
    {
        byte[][] products = _field.GetMixProducts(inverse);
        byte[] first = products[0];
        byte[] second = products[1];
        byte[] third = products[2];
        byte[] fourth = products[3];

        for (int index = 0; index < state.Length; index += 4)
        {
            byte a = state[index];
            byte b = state[index + 1];
            byte c = state[index + 2];
            byte d = state[index + 3];
            state[index] = Sum(first[a], second[b], third[c], fourth[d]);
            state[index + 1] = Sum(fourth[a], first[b], second[c], third[d]);
            state[index + 2] = Sum(third[a], fourth[b], first[c], second[d]);
            state[index + 3] = Sum(second[a], third[b], fourth[c], first[d]);
        }
    }

    private static byte Sum(byte first, byte second, byte third, byte fourth) =>
        RijndaelField.Add(RijndaelField.Add(first, second), RijndaelField.Add(third, fourth));
}
