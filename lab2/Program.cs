using System.Numerics;
using CryptographyLab2;

var numberTheory = new NumberTheoryService();

Console.WriteLine("Lab 2, part 1: number theory");
Console.WriteLine($"Legendre (5/11) = {numberTheory.LegendreSymbol(5, 11)}");
Console.WriteLine($"Legendre (2/11) = {numberTheory.LegendreSymbol(2, 11)}");
Console.WriteLine($"Jacobi (2/15) = {numberTheory.JacobiSymbol(2, 15)}");
Console.WriteLine($"Jacobi (3/15) = {numberTheory.JacobiSymbol(3, 15)}");

BigInteger a = 240;
BigInteger b = 46;
ExtendedGcdResult bezout = numberTheory.ExtendedGreatestCommonDivisor(a, b);
Console.WriteLine($"Euclidean gcd({a}, {b}) = {numberTheory.GreatestCommonDivisor(a, b)}");
Console.WriteLine($"Extended gcd: {bezout.Gcd} = {a} * {bezout.X} + {b} * {bezout.Y}");
Console.WriteLine($"Binary gcd({a}, {b}) = {numberTheory.BinaryGreatestCommonDivisor(a, b)}");
Console.WriteLine($"4^13 mod 497 = {numberTheory.ModularPower(4, 13, 497)}");

foreach (BigInteger n in new BigInteger[] { 1, 2, 8, 9, 36 })
{
    BigInteger definition = numberTheory.EulerTotientByDefinition(n);
    BigInteger factorization = numberTheory.EulerTotientByFactorization(n);
    BigInteger fourier = numberTheory.EulerTotientByFourier(n);
    BigInteger carmichael = numberTheory.CarmichaelFunction(n);

    if (definition != factorization || definition != fourier)
        throw new InvalidOperationException($"Totient methods disagree for n = {n}.");

    Console.WriteLine($"n={n,2}: phi definition={definition,2}, factorization={factorization,2}, " +
        $"Fourier={fourier,2}; lambda={carmichael}");
}

Console.WriteLine();
Console.WriteLine("Lab 2, part 2: probabilistic primality tests (confidence 0.999)");
IPrimalityTest[] tests =
[
    new FermatPrimalityTest(numberTheory),
    new SolovayStrassenPrimalityTest(numberTheory),
    new MillerRabinPrimalityTest(numberTheory)
];

foreach (IPrimalityTest test in tests)
{
    Console.Write($"{test.GetType().Name,-34}");
    foreach (BigInteger candidate in new BigInteger[] { 97, 221, 561 })
    {
        string verdict = test.IsProbablyPrime(candidate, 0.999)
            ? "probable prime"
            : "composite";
        Console.Write($" {candidate}: {verdict,-14}");
    }
    Console.WriteLine();
}
