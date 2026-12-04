using System.Collections.Concurrent;

namespace CryptographyLab3;

internal sealed class RijndaelField
{
    private static readonly BinaryPolynomialService Polynomials = new();
    private static readonly ConcurrentDictionary<byte, RijndaelField> Fields = new();

    private readonly byte _modulus;
    private readonly Lazy<byte[]> _forwardSubstitution;
    private readonly Lazy<byte[]> _inverseSubstitution;
    private readonly Lazy<byte[][]> _forwardProducts;
    private readonly Lazy<byte[][]> _inverseProducts;

    private RijndaelField(byte modulus)
    {
        Polynomials.ValidateModulus(modulus);
        _modulus = modulus;
        _forwardSubstitution = new(() => BuildTable(SubstituteForward));
        _inverseSubstitution = new(() => BuildTable(SubstituteInverse));
        _forwardProducts = new(() => BuildProducts([2, 3, 1, 1]));
        _inverseProducts = new(() => BuildProducts([14, 11, 13, 9]));
    }

    internal static RijndaelField ForModulus(byte modulus) =>
        Fields.GetOrAdd(modulus, static value => new RijndaelField(value));

    internal static byte Add(byte left, byte right) => Polynomials.Add(left, right);

    internal byte Multiply(byte left, byte right) => Polynomials.Multiply(left, right, _modulus);

    internal byte[] GetSubstitution(bool inverse) =>
        inverse ? _inverseSubstitution.Value : _forwardSubstitution.Value;

    internal byte[][] GetMixProducts(bool inverse) =>
        inverse ? _inverseProducts.Value : _forwardProducts.Value;

    private byte SubstituteForward(byte value)
    {
        byte inverse = InverseOrZero(value);
        return (byte)(inverse ^ RotateLeft(inverse, 1) ^ RotateLeft(inverse, 2) ^
            RotateLeft(inverse, 3) ^ RotateLeft(inverse, 4) ^ 0x63);
    }

    private byte SubstituteInverse(byte value)
    {
        byte inverseAffine = (byte)(RotateLeft(value, 1) ^ RotateLeft(value, 3) ^
            RotateLeft(value, 6) ^ 0x05);
        return InverseOrZero(inverseAffine);
    }

    private byte[][] BuildProducts(byte[] coefficients) =>
        coefficients.Select(coefficient => BuildTable(value => Multiply(coefficient, value))).ToArray();

    private static byte[] BuildTable(Func<byte, byte> calculate)
    {
        var table = new byte[256];
        for (int value = 0; value < table.Length; value++)
        {
            table[value] = calculate((byte)value);
        }

        return table;
    }

    private byte InverseOrZero(byte value) => value == 0 ? (byte)0 : Polynomials.Inverse(value, _modulus);

    private static byte RotateLeft(byte value, int count) =>
        (byte)((value << count) | (value >> (8 - count)));
}
