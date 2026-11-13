using System.Numerics;

namespace CryptographyLab2;

internal static class UniformBigInteger
{
    public static BigInteger Below(BigInteger exclusiveUpperBound)
    {
        if (exclusiveUpperBound <= 0)
            throw new ArgumentOutOfRangeException(nameof(exclusiveUpperBound));

        byte[] upper = (exclusiveUpperBound - 1).ToByteArray(
            isUnsigned: true, isBigEndian: true);
        byte[] bytes = new byte[upper.Length];
        int significantBits = 0;
        for (byte part = upper[0]; part != 0; part >>= 1) significantBits++;
        byte mask = (byte)((1 << significantBits) - 1);

        BigInteger value;
        do
        {
            Random.Shared.NextBytes(bytes);
            bytes[0] &= mask;
            value = new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
        }
        while (value >= exclusiveUpperBound);

        return value;
    }
}
