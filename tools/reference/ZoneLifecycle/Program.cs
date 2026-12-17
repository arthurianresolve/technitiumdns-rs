using System.Globalization;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text.Json;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;

static partial class ZoneProbe
{
    static async Task Main(string[] args)
    {
        if (args.Length != 4 || !OperatingSystem.IsLinux() || !args[1].StartsWith("net:[", StringComparison.Ordinal)
            || new FileInfo("/proc/self/ns/net").LinkTarget is not string current || current == args[1]
            || !File.ReadLines("/proc/net/dev").Skip(2).Select(line => line.Split(':')[0].Trim()).SequenceEqual(["lo"])
            || Directory.EnumerateFileSystemEntries(args[0]).Any())
            throw new ArgumentException("Use an empty config directory and a fresh loopback-only network namespace");

        CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
        AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
            ? throw new FileNotFoundException("Excluded advisory dependency from zone capture") : null;
        CheckAssemblies();
        using var manifest = JsonDocument.Parse(File.ReadAllText(args[2]));
        using var provenance = JsonDocument.Parse(File.ReadAllText(args[3]));
        var hashes = manifest.RootElement.GetProperty("build_sha256");
        var common = provenance.RootElement.GetProperty("provenance").GetProperty("assemblies").EnumerateArray()
            .Single(row => row.GetProperty("identity").GetString()!.StartsWith("DnsServerCore.ApplicationCommon, ", StringComparison.Ordinal));
        foreach (var assembly in new[] { typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly, typeof(IDnsRequestBlockingHandler).Assembly })
        {
            string name = assembly.GetName().Name!;
            string digest = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
            string? expected = name == "DnsServerCore.ApplicationCommon"
                ? common.GetProperty("sha256").GetString() : hashes.GetProperty(name).GetString();
            if (digest != expected)
                throw new InvalidDataException($"Reference assembly has the wrong digest: {name}");
            Emit(new { assembly = assembly.FullName, digest });
        }
        Emit(new { runtime = Environment.Version.ToString(), process = Environment.ProcessId });
        await Publication(args[0]);
        CheckAssemblies();
        await Delegation(args[0]);
        CheckAssemblies();
    }

    static void Emit(object value) => Console.WriteLine(JsonSerializer.Serialize(value));

    static void CheckAssemblies()
    {
        if (AppDomain.CurrentDomain.GetAssemblies().Any(a => a.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");
    }
}
