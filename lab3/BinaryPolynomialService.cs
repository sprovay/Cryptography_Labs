using System.Numerics;

namespace CryptographyLab3;

/// <summary>Operations on binary polynomials and elements of GF(2^8).</summary>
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

        // The nonzero elements of GF(2^8) form a group of order 255.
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

    /// <summary>Tests the polynomial x^8 plus the coefficients encoded in modulus.</summary>
    public bool IsIrreducible(byte modulus) => IrreducibleModuli.Contains(modulus);

    public IReadOnlyList<byte> GetIrreducibleModuli() => IrreducibleModuli;

    /// <summary>
    /// Factors a positive coefficient bit mask over GF(2), including repeated factors.
    /// The unit polynomial 1 has an empty factorization.
    /// </summary>
    public IReadOnlyList<BigInteger> Factor(BigInteger polynomial)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(polynomial);

        var factors = new List<BigInteger>();
        var pending = new Stack<(BigInteger Polynomial, int Multiplicity)>();
        pending.Push((polynomial, 1));

        while (pending.TryPop(out var item))
        {
            (BigInteger current, int multiplicity) = item;
            if (current.IsOne)
            {
                continue;
            }

            BigInteger derivative = Derivative(current);
            if (derivative.IsZero)
            {
                pending.Push((SquareRoot(current), checked(multiplicity * 2)));
                continue;
            }

            BigInteger commonFactor = GreatestCommonDivisor(current, derivative);
            if (!commonFactor.IsOne)
            {
                pending.Push((commonFactor, multiplicity));
                pending.Push((Divide(current, commonFactor, out _), multiplicity));
                continue;
            }

            foreach (BigInteger factor in FactorSquareFree(current))
            {
                for (int copy = 0; copy < multiplicity; copy++)
                {
                    factors.Add(factor);
                }
            }
        }

        factors.Sort();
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
        // A reducible degree-eight polynomial has a factor of degree at most four.
        // The caller already excluded multiples of x, so only odd masks are needed.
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

    private static List<BigInteger> FactorSquareFree(BigInteger polynomial)
    {
        var factors = new List<BigInteger> { polynomial };
        foreach (BigInteger basisVector in BerlekampBasis(polynomial))
        {
            // On each irreducible factor a fixed point of squaring is either 0 or 1.
            if (basisVector.IsOne)
            {
                continue;
            }

            int factorCount = factors.Count;
            for (int index = 0; index < factorCount; index++)
            {
                BigInteger factor = factors[index];
                BigInteger common = GreatestCommonDivisor(factor, basisVector);
                if (!common.IsOne && common != factor)
                {
                    factors[index] = common;
                    factors.Add(Divide(factor, common, out _));
                }
            }
        }

        return factors;
    }

    private static IEnumerable<BigInteger> BerlekampBasis(BigInteger polynomial)
    {
        int degree = Degree(polynomial);
        var images = new BigInteger[degree];
        var preimages = new BigInteger[degree];
        BigInteger reducedSquare = BigInteger.One;

        // Reduce the columns of the map g -> (g^2 - g) mod polynomial over GF(2).
        for (int index = 0; index < degree; index++)
        {
            BigInteger preimage = BigInteger.One << index;
            BigInteger image = reducedSquare ^ preimage;
            while (!image.IsZero)
            {
                int pivot = Degree(image);
                if (images[pivot].IsZero)
                {
                    images[pivot] = image;
                    preimages[pivot] = preimage;
                    break;
                }

                image ^= images[pivot];
                preimage ^= preimages[pivot];
            }

            if (image.IsZero)
            {
                yield return preimage;
            }

            Divide(reducedSquare << 2, polynomial, out reducedSquare);
        }
    }

    private static BigInteger Derivative(BigInteger polynomial)
    {
        BigInteger derivative = BigInteger.Zero;
        for (int exponent = 0; !polynomial.IsZero; exponent += 2, polynomial >>= 2)
        {
            if ((polynomial & 2) != 0)
            {
                derivative |= BigInteger.One << exponent;
            }
        }

        return derivative;
    }

    private static BigInteger SquareRoot(BigInteger polynomial)
    {
        BigInteger root = BigInteger.Zero;
        for (int exponent = 0; !polynomial.IsZero; exponent++, polynomial >>= 2)
        {
            if (!polynomial.IsEven)
            {
                root |= BigInteger.One << exponent;
            }
        }

        return root;
    }

    private static BigInteger GreatestCommonDivisor(BigInteger left, BigInteger right)
    {
        while (!right.IsZero)
        {
            Divide(left, right, out BigInteger remainder);
            left = right;
            right = remainder;
        }

        return left;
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
