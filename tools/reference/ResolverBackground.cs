// Disposable loopback host for the pinned DnsServer assemblies. The Python
// client owns the upstream socket, release order and response assertions.
using System.Net;
using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

if (args.Length != 3 || new FileInfo("/proc/self/ns/net").LinkTarget == args[0]
    || Environment.ProcessorCount != 1)
    throw new ArgumentException("Expected an isolated single-processor loopback run");

AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency") : null;
var assemblies = new[] { typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly,
    Assembly.Load("DnsServerCore.ApplicationCommon") }.Select(a => new {
        identity = a.FullName,
        sha256 = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(a.Location)))
    }).ToArray();
if (!JsonElement.DeepEquals(JsonSerializer.SerializeToElement(assemblies),
                            JsonDocument.Parse(File.ReadAllText(args[2])).RootElement))
    throw new InvalidDataException("Reference assemblies differ");

var folder = Directory.GetCurrentDirectory();
var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
var peer = new IPEndPoint(IPAddress.Parse("127.0.0.12"), int.Parse(args[1]));
await using var log = new LogManager(true, folder);
await using var server = new DnsServer(folder, folder, endpoint, log, "fixture.example");
server.Recursion = DnsServerRecursion.Allow;
server.EnableBlocking = server.DnssecValidation = false;
server.MaxConcurrentResolutionsPerCore = 1;
server.EnableCachePrefetch = true;
server.CachePrefetchEligibility = 2;
server.CachePrefetchTrigger = 20;
server.ServeStale = true;
server.ServeStaleMaxWaitTime = 150;
server.CacheZoneManager.MinimumRecordTtl = 0;
server.CacheZoneManager.ServeStaleTtl = 30;
server.CacheZoneManager.ServeStaleAnswerTtl = 7;
server.ClientTimeout = 2800;
server.ForwarderTimeout = 5000;
server.ForwarderRetries = 1;
server.UdpPayloadSize = 1232;
server.Forwarders = [new NameServerAddress(peer)];
if (server.AuthZoneManager.CreatePrimaryZone("control.test") is null)
    throw new InvalidDataException("Missing local authority");
server.AuthZoneManager.SetRecord("control.test", new DnsResourceRecord("probe.control.test",
    DnsResourceRecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Parse("192.0.2.77"))));
await server.StartAsync(true);
const BindingFlags hidden = BindingFlags.Instance | BindingFlags.NonPublic;
var pool = typeof(DnsServer).GetField("_resolverTaskPool", hidden)!.GetValue(server)!;
var tasks = typeof(DnsServer).GetField("_resolverTasks", hidden)!.GetValue(server)!;
var channel = pool.GetType().GetField("_channel", hidden)!.GetValue(pool)!;
var reader = channel.GetType().GetProperty("Reader")!.GetValue(channel)!;
int Get(object target, string name) => (int)target.GetType().GetProperty(name)!.GetValue(target)!;
Console.WriteLine(JsonSerializer.Serialize(new {
    pid = Environment.ProcessId, runtime = Environment.Version.ToString(), assemblies,
    workers = Get(pool, "MaximumConcurrencyLevel"), queue = Get(pool, "QueueSize"),
    trigger = server.CachePrefetchTrigger, wait = server.ServeStaleMaxWaitTime,
    stale_ttl = server.CacheZoneManager.ServeStaleAnswerTtl
}));
while (Console.ReadLine() is string line)
{
    if (line == "stop") break;
    if (line != "snapshot") throw new InvalidDataException("Unexpected observer command");
    Console.WriteLine(JsonSerializer.Serialize(new {
        flights = Get(tasks, "Count"), queued = Get(reader, "Count")
    }));
}
await server.StopAsync();
if (AppDomain.CurrentDomain.GetAssemblies().Any(a => a.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Excluded advisory dependency loaded");
