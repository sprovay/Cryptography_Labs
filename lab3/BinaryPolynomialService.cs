using System.Numerics;

namespace CryptographyLab3;

public sealed class BinaryPolynomialService
{
    private const int LeadingModulusBit = 1 << 8;
    private static readonly IReadOnlyList<byte> IrreducibleModuli = FindIrreducibleModuli();

    public byte Add(byte left, byte right) => (byte)(left ^ right);

    public byte Multiply(byte left, byte right, byte modulus)
    {
        ValidateModulus(modulus);
        return MultiplyCore(left, right, modulus);
    }

    public byte Inverse(byte element, byte modulus)
    {
        ValidateModulus(modulus);
        if (element == 0)
        {
            throw new DivideByZeroException("Zero has no multiplicative inverse.");
        }

        byte result = 1;
        byte power = element;
        for (int exponent = 254; exponent > 0; exponent >>= 1)
        {
            if ((exponent & 1) != 0)
            {
                result = MultiplyCore(result, power, modulus);
            }

            power = MultiplyCore(power, power, modulus);
        }

        return result;
    }

    public bool IsIrreducible(byte modulus) => IrreducibleModuli.Contains(modulus);

    public IReadOnlyList<byte> GetIrreducibleModuli() => IrreducibleModuli;

    public IReadOnlyList<BigInteger> Factor(BigInteger polynomial)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(polynomial);

        var factors = new List<BigInteger>();
        for (BigInteger divisor = 2; Degree(divisor) <= Degree(polynomial) / 2; divisor++)
        {
            while (true)
            {
                BigInteger quotient = Divide(polynomial, divisor, out BigInteger remainder);
                if (!remainder.IsZero)
                {
                    break;
                }

                factors.Add(divisor);
                polynomial = quotient;
            }
        }

        if (!polynomial.IsOne)
        {
            factors.Add(polynomial);
        }

        return factors.AsReadOnly();
    }

    internal void ValidateModulus(byte modulus)
    {
        if (!IsIrreducible(modulus))
        {
            throw new ArgumentException(
                $"The polynomial 0x{(LeadingModulusBit | modulus):X3} is reducible over GF(2).",
                nameof(modulus));
        }
    }

    private static byte MultiplyCore(byte left, byte right, byte modulus)
    {
        int product = 0;
        int multiplicand = left;
        int fullModulus = LeadingModulusBit | modulus;

        for (int multiplier = right; multiplier != 0; multiplier >>= 1)
        {
            if ((multiplier & 1) != 0)
            {
                product ^= multiplicand;
            }

            multiplicand <<= 1;
            if ((multiplicand & LeadingModulusBit) != 0)
            {
                multiplicand ^= fullModulus;
            }
        }

        return (byte)product;
    }

    private static IReadOnlyList<byte> FindIrreducibleModuli()
    {
        var moduli = new List<byte>();
        for (int lowBits = 1; lowBits <= byte.MaxValue; lowBits += 2)
        {
            int polynomial = LeadingModulusBit | lowBits;
            if (!HasSmallDivisor(polynomial))
            {
                moduli.Add((byte)lowBits);
            }
        }

        return moduli.AsReadOnly();
    }

    private static bool HasSmallDivisor(int polynomial)
    {
        for (int divisor = 3; divisor < (1 << 5); divisor += 2)
        {
            Divide(polynomial, divisor, out BigInteger remainder);
            if (remainder.IsZero)
            {
                return true;
            }
        }

        return false;
    }

    private static BigInteger Divide(
        BigInteger dividend, BigInteger divisor, out BigInteger remainder)
    {
        BigInteger quotient = BigInteger.Zero;
        remainder = dividend;
        int divisorDegree = Degree(divisor);
        int shift = Degree(remainder) - divisorDegree;
        while (shift >= 0)
        {
            quotient |= BigInteger.One << shift;
            remainder ^= divisor << shift;
            shift = Degree(remainder) - divisorDegree;
        }

        return quotient;
    }

    private static int Degree(BigInteger polynomial) =>
        checked((int)(polynomial.GetBitLength() - 1));
}
