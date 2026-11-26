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
        _forwardSubstitution = new Lazy<byte[]>(BuildForwardSubstitution);
        _inverseSubstitution = new Lazy<byte[]>(BuildInverseSubstitution);
        _forwardProducts = new Lazy<byte[][]>(() => BuildProducts([2, 3, 1, 1]));
        // Products of the forward and inverse coefficients have degree at most four.
        // Their inverse matrix identity therefore holds for every degree-eight modulus.
        _inverseProducts = new Lazy<byte[][]>(() => BuildProducts([14, 11, 13, 9]));
    }

    internal static RijndaelField ForModulus(byte modulus) =>
        Fields.GetOrAdd(modulus, static value => new RijndaelField(value));

    internal static byte Add(byte left, byte right) => Polynomials.Add(left, right);

    internal byte Multiply(byte left, byte right) => Polynomials.Multiply(left, right, _modulus);

    internal byte[] GetSubstitution(bool inverse) =>
        inverse ? _inverseSubstitution.Value : _forwardSubstitution.Value;

    internal byte[][] GetMixProducts(bool inverse) =>
        inverse ? _inverseProducts.Value : _forwardProducts.Value;

    private byte[] BuildForwardSubstitution()
    {
        var substitution = new byte[256];
        for (int value = 0; value < substitution.Length; value++)
        {
            byte inverse = InverseOrZero((byte)value);
            substitution[value] = (byte)(inverse ^ RotateLeft(inverse, 1) ^
                RotateLeft(inverse, 2) ^ RotateLeft(inverse, 3) ^ RotateLeft(inverse, 4) ^ 0x63);
        }

        return substitution;
    }

    private byte[] BuildInverseSubstitution()
    {
        var substitution = new byte[256];
        for (int value = 0; value < substitution.Length; value++)
        {
            byte input = (byte)value;
            byte inverseAffine = (byte)(RotateLeft(input, 1) ^ RotateLeft(input, 3) ^
                RotateLeft(input, 6) ^ 0x05);
            substitution[value] = InverseOrZero(inverseAffine);
        }

        return substitution;
    }

    private byte[][] BuildProducts(byte[] coefficients)
    {
        var products = new byte[coefficients.Length][];
        for (int index = 0; index < coefficients.Length; index++)
        {
            var row = new byte[256];
            for (int value = 0; value < row.Length; value++)
            {
                row[value] = Multiply(coefficients[index], (byte)value);
            }

            products[index] = row;
        }

        return products;
    }

    private byte InverseOrZero(byte value) => value == 0 ? (byte)0 : Polynomials.Inverse(value, _modulus);

    private static byte RotateLeft(byte value, int count) =>
        (byte)((value << count) | (value >> (8 - count)));
}
