using System.Numerics;

namespace CryptographyLab2;

public sealed class NumberTheoryService
{
    public BigInteger GreatestCommonDivisor(BigInteger a, BigInteger b)
    {
        a = BigInteger.Abs(a);
        b = BigInteger.Abs(b);

        while (b != 0)
        {
            (a, b) = (b, a % b);
        }

        return a;
    }

    public ExtendedGcdResult ExtendedGreatestCommonDivisor(
        BigInteger a,
        BigInteger b)
    {
        BigInteger oldR = BigInteger.Abs(a);
        BigInteger r = BigInteger.Abs(b);
        BigInteger oldX = 1;
        BigInteger x = 0;
        BigInteger oldY = 0;
        BigInteger y = 1;

        while (r != 0)
        {
            BigInteger quotient = oldR / r;
            (oldR, r) = (r, oldR - quotient * r);
            (oldX, x) = (x, oldX - quotient * x);
            (oldY, y) = (y, oldY - quotient * y);
        }

        return new ExtendedGcdResult(
            oldR,
            a.Sign < 0 ? -oldX : oldX,
            b.Sign < 0 ? -oldY : oldY);
    }

    public BigInteger BinaryGreatestCommonDivisor(BigInteger a, BigInteger b)
    {
        a = BigInteger.Abs(a);
        b = BigInteger.Abs(b);

        if (a == 0) return b;
        if (b == 0) return a;

        int commonPowerOfTwo = 0;
        while (a.IsEven && b.IsEven)
        {
            a >>= 1;
            b >>= 1;
            commonPowerOfTwo++;
        }

        while (a.IsEven) a >>= 1;

        do
        {
            while (b.IsEven) b >>= 1;
            if (a > b) (a, b) = (b, a);
            b -= a;
        }
        while (b != 0);

        return a << commonPowerOfTwo;
    }

    public BigInteger ModularPower(
        BigInteger value,
        BigInteger exponent,
        BigInteger modulus)
    {
        if (exponent < 0)
            throw new ArgumentOutOfRangeException(nameof(exponent), "The exponent must be nonnegative.");
        if (modulus <= 0)
            throw new ArgumentOutOfRangeException(nameof(modulus), "The modulus must be positive.");

        BigInteger result = 1 % modulus;
        BigInteger factor = PositiveRemainder(value, modulus);

        while (exponent > 0)
        {
            if (!exponent.IsEven) result = result * factor % modulus;
            exponent >>= 1;
            if (exponent > 0) factor = factor * factor % modulus;
        }

        return result;
    }

    public int LegendreSymbol(BigInteger a, BigInteger p)
    {
        if (p <= 2 || p.IsEven)
            throw new ArgumentOutOfRangeException(nameof(p), "The denominator must be an odd prime.");

        a = PositiveRemainder(a, p);
        if (a == 0) return 0;

        BigInteger residue = ModularPower(a, (p - 1) / 2, p);
        if (residue == 1) return 1;
        if (residue == p - 1) return -1;

        throw new ArgumentException("The denominator must be prime.", nameof(p));
    }

    public int JacobiSymbol(BigInteger a, BigInteger n)
    {
        if (n <= 0 || n.IsEven)
            throw new ArgumentOutOfRangeException(nameof(n), "The denominator must be positive and odd.");

        a = PositiveRemainder(a, n);
        int sign = 1;

        while (a != 0)
        {
            while (a.IsEven)
            {
                a >>= 1;
                BigInteger remainder = n % 8;
                if (remainder == 3 || remainder == 5) sign = -sign;
            }

            (a, n) = (n, a);
            if (a % 4 == 3 && n % 4 == 3) sign = -sign;
            a %= n;
        }

        return n == 1 ? sign : 0;
    }

    public BigInteger EulerTotientByDefinition(BigInteger n)
    {
        RequirePositive(n, nameof(n));
        BigInteger count = 0;

        for (BigInteger k = 1; k <= n; k++)
        {
            if (GreatestCommonDivisor(k, n) == 1) count++;
        }

        return count;
    }

    public BigInteger EulerTotientByFactorization(BigInteger n)
    {
        RequirePositive(n, nameof(n));
        BigInteger result = n;

        foreach (var (prime, _) in Factorize(n))
        {
            result = result / prime * (prime - 1);
        }

        return result;
    }

    public BigInteger EulerTotientByFourier(BigInteger n)
    {
        RequirePositive(n, nameof(n));
        if (n > int.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(n),
                "The direct Fourier sum supports terms.");

        int count = (int)n;
        double sum = 0;

        for (long k = 1; k <= count; k++)
        {
            double angle = 2.0 * Math.PI * k / count;
            double term = (double)GreatestCommonDivisor(k, n) * Math.Cos(angle);
            sum += term;
        }

        double rounded = Math.Round(sum);
        if (!double.IsFinite(sum) || Math.Abs(sum - rounded) > 0.25)
            throw new ArithmeticException("The Fourier sum lost too much floating-point precision.");

        return new BigInteger(rounded);
    }

    public BigInteger CarmichaelFunction(BigInteger n)
    {
        RequirePositive(n, nameof(n));
        BigInteger result = 1;

        foreach ((BigInteger prime, int exponent) in Factorize(n))
        {
            BigInteger primePowerValue = prime == 2 && exponent >= 3
                ? BigInteger.One << (exponent - 2)
                : (prime - 1) * Power(prime, exponent - 1);

            result = result / GreatestCommonDivisor(result, primePowerValue)
                * primePowerValue;
        }

        return result;
    }

    private static BigInteger PositiveRemainder(BigInteger value, BigInteger modulus)
    {
        BigInteger remainder = value % modulus;
        return remainder < 0 ? remainder + modulus : remainder;
    }

    private static void RequirePositive(BigInteger value, string parameterName)
    {
        if (value <= 0)
            throw new ArgumentOutOfRangeException(parameterName, "The value must be positive.");
    }

    private static BigInteger Power(BigInteger value, int exponent)
    {
        BigInteger result = 1;
        while (exponent > 0)
        {
            if ((exponent & 1) != 0) result *= value;
            exponent >>= 1;
            if (exponent > 0) value *= value;
        }

        return result;
    }

    private static List<(BigInteger Prime, int Exponent)> Factorize(BigInteger n)
    {
        var factors = new List<(BigInteger Prime, int Exponent)>();
        BigInteger divisor = 2;

        while (divisor <= n / divisor)
        {
            if (n % divisor != 0)
            {
                divisor = divisor == 2 ? 3 : divisor + 2;
                continue;
            }

            int exponent = 0;
            do
            {
                n /= divisor;
                exponent++;
            }
            while (n % divisor == 0);

            factors.Add((divisor, exponent));
            divisor = divisor == 2 ? 3 : divisor + 2;
        }

        if (n > 1) factors.Add((n, 1));
        return factors;
    }
}
