using CryptographyLab3;

if (args.Length > 2 || args is ["--help"] or ["-h"])
{
    Console.WriteLine("Usage: dotnet run --project lab3 -- [input-directory] [output-directory]");
    return args.Length > 2 ? 2 : 0;
}

string? labDirectory = args.Length < 2 ? FindLabDirectory() : null;
string inputDirectory = args.Length >= 1
    ? args[0]
    : Path.Combine(labDirectory!, "..", "lab1", "test-files");
string outputDirectory = args.Length == 2
    ? args[1]
    : Path.Combine(labDirectory!, "rijndael-demo");

await RijndaelDemonstration.RunAsync(inputDirectory, outputDirectory);
return 0;

static string FindLabDirectory()
{
    for (var directory = new DirectoryInfo(AppContext.BaseDirectory);
         directory is not null;
         directory = directory.Parent)
    {
        if (File.Exists(Path.Combine(directory.FullName, "lab3.csproj")))
        {
            return directory.FullName;
        }
    }

    throw new DirectoryNotFoundException("Pass input and output directories when running outside the lab3 project.");
}
