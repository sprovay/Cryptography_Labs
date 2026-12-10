using System.Diagnostics;
using System.Numerics;
using System.Text.RegularExpressions;
using NUnit.Framework;

namespace CryptographyLab4.Tests;

[TestFixture]
public class DiffieHellmanTests
{
    [Test]
    public void BothParticipantsComputeTheSameSecret()
    {
        var alice = new DiffieHellmanParticipant();
        var bob = new DiffieHellmanParticipant();

        BigInteger aliceSecret = alice.Agree(bob.PublicValue);
        BigInteger bobSecret = bob.Agree(alice.PublicValue);

        Assert.That(aliceSecret, Is.EqualTo(bobSecret));
        Assert.That(aliceSecret, Is.InRange(BigInteger.One, new BigInteger(22)));
    }

    [TestCase(0)]
    [TestCase(1)]
    [TestCase(23)]
    public void RejectsInvalidPublicValues(int publicValue)
    {
        var participant = new DiffieHellmanParticipant();
        Assert.Throws<ArgumentOutOfRangeException>(() => participant.Agree(publicValue));
    }

    [Test]
    public async Task DemoDecryptsWithBothCiphersInAnotherProcess()
    {
        var startInfo = new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        startInfo.ArgumentList.Add(typeof(DiffieHellmanParticipant).Assembly.Location);

        using Process demo = Process.Start(startInfo)
            ?? throw new InvalidOperationException("Could not start the lab4 demo.");
        Task<string> outputTask = demo.StandardOutput.ReadToEndAsync();
        Task<string> errorsTask = demo.StandardError.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try
        {
            await demo.WaitForExitAsync(timeout.Token);
        }
        finally
        {
            if (!demo.HasExited)
            {
                demo.Kill(entireProcessTree: true);
                await demo.WaitForExitAsync();
            }
        }

        string output = await outputTask;
        Assert.That(demo.ExitCode, Is.Zero, await errorsTask);
        Assert.That(output, Does.Contain("p = 23, g = 5"));
        Assert.That(output, Does.Contain("[OK] DES CBC/PKCS#7"));
        Assert.That(output, Does.Contain("[OK] Rijndael-128 CBC/PKCS#7"));

        Match processes = Regex.Match(output, @"Alice PID (\d+), Bob PID (\d+)");
        Assert.That(processes.Success, Is.True, output);
        Assert.That(processes.Groups[1].Value, Is.Not.EqualTo(processes.Groups[2].Value));
    }
}
