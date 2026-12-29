// Expose only feed publication to the isolated S04-IMPACT-002 UDP observer.
using System.Globalization;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;

if (args.Length != 5 || new FileInfo("/proc/self/ns/net").LinkTarget == args[0])
    throw new ArgumentException("Run the CNAME refresh probe in a separate network namespace");
CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
using var manifest = JsonDocument.Parse(File.ReadAllBytes(args[1]));
using var inputs = JsonDocument.Parse(File.ReadAllBytes(args[2]));
var spec = inputs.RootElement;
var assemblies = new List<object>();
foreach (var assembly in new[] { typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly })
{
    string name = assembly.GetName().Name!;
    string sha256 = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
    if (sha256 != manifest.RootElement.GetProperty("build_sha256").GetProperty(name).GetString())
    {
        Console.Error.WriteLine($"Reference assembly digest mismatch: {name}");
        return 1;
    }
    assemblies.Add(new { identity = assembly.FullName, sha256 });
}

var endpoint = new IPEndPoint(IPAddress.Loopback, 54055);
var upstream = new IPEndPoint(IPAddress.Loopback, ushort.Parse(args[4], CultureInfo.InvariantCulture));
await using var log = new LogManager(true, args[3]);
await using var server = new DnsServer(args[3], args[3], endpoint, log, spec.GetProperty("server_domain").GetString()!);
server.DnssecValidation = false;
server.Recursion = DnsServerRecursion.Allow;
server.EnableCachePrefetch = false;
server.ServeStale = false;
server.Forwarders = [new NameServerAddress(upstream)];
server.ForwarderRetries = 1;
server.EnableBlocking = true;
server.BlockingType = DnsServerBlockingType.NxDomain;
server.AllowTxtBlockingReport = true;
server.BlockingAnswerTtl = spec.GetProperty("block_ttl").GetUInt32();
server.UdpPayloadSize = spec.GetProperty("udp_limit").GetUInt16();
await server.StartAsync(true);
var lists = server.BlockListZoneManager;
lists.BlockListUpdateIntervalHours = 0;
var source = new Uri(spec.GetProperty("feed_url").GetString()!);
lists.BlockListUrls = [source.AbsoluteUri];
const BindingFlags privateMethod = BindingFlags.Instance | BindingFlags.NonPublic;
var cachePath = lists.GetType().GetMethod("GetBlockListFilePath", privateMethod)!;
string path = (string)cachePath.Invoke(lists, [source])!;
var reload = lists.GetType().GetMethod("LoadBlockLists", privateMethod)!;
Console.WriteLine(JsonSerializer.Serialize(new {
    pid = Environment.ProcessId, runtime = Environment.Version.ToString(),
    culture = CultureInfo.CurrentCulture.Name, assemblies,
}));

// Keep the same server and resolver cache for every publication in this run.
while (Console.ReadLine() is string state)
{
    var item = spec.GetProperty("cases").EnumerateArray().Single(test => test.GetProperty("name").GetString() == state);
    string domain = item.GetProperty("blocked").GetString() ?? "unrelated.example.com";
    File.WriteAllText(path, domain + "\n");
    reload.Invoke(lists, []);
    Console.WriteLine(Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path))));
}
await server.StopAsync();
if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Advisory dependency loaded");
return 0;
