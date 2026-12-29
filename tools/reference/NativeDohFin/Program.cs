using System.Globalization;
using System.Net;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text.Json;
using AdvancedForwarding;
using DnsServerCore;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;

// Development-only native forwarding host; the driver owns client and peer traffic.
if (args.Length != 6 || new FileInfo("/proc/self/ns/net").LinkTarget == args[0])
    throw new ArgumentException("Run through the isolated native DoH FIN capture");
CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from native DoH capture") : null;

using var manifest = JsonDocument.Parse(File.ReadAllText(args[1]));
using var commonReference = JsonDocument.Parse(File.ReadAllText(args[2]));
using var inputs = JsonDocument.Parse(File.ReadAllText(args[3]));
var pins = manifest.RootElement.GetProperty("build_sha256");
var common = commonReference.RootElement.GetProperty("provenance").GetProperty("assemblies").EnumerateArray()
    .Single(row => row.GetProperty("identity").GetString()!.StartsWith("DnsServerCore.ApplicationCommon, ", StringComparison.Ordinal));
var assemblies = new[] { typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly,
    typeof(IDnsServer).Assembly, typeof(App).Assembly }.Select(assembly =>
{
    string name = assembly.GetName().Name!;
    string sha256 = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
    string? expected = name switch {
        "DnsServerCore.ApplicationCommon" => common.GetProperty("sha256").GetString(),
        "AdvancedForwardingApp" => args[4],
        _ => pins.GetProperty(name).GetString(),
    };
    if (sha256 != expected)
        throw new InvalidDataException($"Native DoH assembly digest mismatch: {name}");
    return new { identity = assembly.FullName, sha256 };
}).ToArray();

var spec = inputs.RootElement;
var listener = IPEndPoint.Parse(spec.GetProperty("listener").GetString()!);
var forwarder = NameServerAddress.Parse(spec.GetProperty("forwarder").GetString()!);
if (!IPAddress.IsLoopback(listener.Address) || forwarder.Protocol != DnsTransportProtocol.Https
    || !IPAddress.IsLoopback(forwarder.IPEndPoint.Address))
    throw new InvalidDataException("Native DoH capture requires loopback HTTPS forwarding");
await using var log = new LogManager(true, args[5]);
await using var server = new DnsServer(args[5], args[5], listener, log, "fixture.example");
server.Recursion = DnsServerRecursion.Allow;
server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
server.CacheZoneManager.MaximumEntries = 64;
server.CacheZoneManager.MinimumRecordTtl = 0;
server.ForwarderRetries = 1;
server.ForwarderTimeout = server.ClientTimeout = 3000;
server.Forwarders = [forwarder];
await server.StartAsync(true);
Console.WriteLine(JsonSerializer.Serialize(new { listener = listener.ToString(),
    runtime = Environment.Version.ToString(), process = Environment.ProcessId, assemblies,
    route = "native-https-forwarder", application_handler = false }));
await Console.In.ReadLineAsync();
Console.WriteLine(JsonSerializer.Serialize(new { retained_entries = server.CacheZoneManager.TotalEntries }));
await server.StopAsync();
