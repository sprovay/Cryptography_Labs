using System.Numerics;
using CryptographyLab2;

namespace CryptographyLab4;

public sealed class DiffieHellmanParticipant
{
    internal const int Modulus = 23;
    internal static readonly BigInteger Generator = new PrimitiveRootService().FindAll(Modulus).First();
    private static readonly NumberTheoryService NumberTheory = new();

    private readonly BigInteger _exponent;

    public DiffieHellmanParticipant()
    {
        _exponent = Random.Shared.Next(1, Modulus - 1);
        PublicValue = NumberTheory.ModularPower(Generator, _exponent, Modulus);
    }

    public BigInteger PublicValue { get; }

    public BigInteger Agree(BigInteger peerPublicValue)
    {
        if (peerPublicValue <= 1 || peerPublicValue >= Modulus)
        {
            throw new ArgumentOutOfRangeException(nameof(peerPublicValue),
                $"The peer value must be between 2 and {Modulus - 1}.");
        }

        return NumberTheory.ModularPower(peerPublicValue, _exponent, Modulus);
    }
}
