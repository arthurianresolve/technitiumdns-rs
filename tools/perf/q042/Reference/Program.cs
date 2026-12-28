// Q042 diagnostic host. The independent Python client owns every expectation.
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;

if (args.Length != 5 || new FileInfo("/proc/self/ns/net").LinkTarget == args[0])
    throw new ArgumentException("Expected a fresh loopback network namespace");
using var pins = JsonDocument.Parse(File.ReadAllText(args[1]));
foreach (var entry in pins.RootElement.GetProperty("assembly_sha256").EnumerateObject())
{
    var file = Path.Combine(AppContext.BaseDirectory, entry.Name + ".dll");
    if (Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(file))) != entry.Value.GetString())
        throw new InvalidDataException($"Reference assembly differs: {entry.Name}");
}
var endpoint = new IPEndPoint(IPAddress.Loopback, int.Parse(args[2]));
var peer = new IPEndPoint(IPAddress.Loopback, int.Parse(args[3]));
var config = Directory.GetCurrentDirectory();
await using var log = new LogManager(true, config);
await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
server.CacheZoneManager.MaximumEntries = 100000;
server.CacheZoneManager.MinimumRecordTtl = 0;
server.Recursion = DnsServerRecursion.Allow;
server.Forwarders = [new NameServerAddress(peer)];
server.ForwarderRetries = 1;
server.ForwarderTimeout = 2000;
server.UdpPayloadSize = 1232;
if (args[4] is "referral" or "held-7")
{
    server.EDnsClientSubnet = true;
    server.EDnsClientSubnetIPv4PrefixLength = 24;
    server.ServeStale = true;
    server.ServeStaleMaxWaitTime = 600;
    server.CacheZoneManager.ServeStaleTtl = 20;
    server.CacheZoneManager.ServeStaleAnswerTtl = args[4] == "held-7" ? (uint)7 : 30;
    server.CacheZoneManager.ServeStaleResetTtl = 10;
    server.ForwarderTimeout = 1000;
    server.ClientTimeout = 2500;
}
else if (args[4] != "forward") throw new ArgumentException("Unknown Q042 profile");
await server.StartAsync(true);
Console.WriteLine($"DNS listening on {endpoint}");
if (Console.ReadLine() != "stop") throw new InvalidDataException("Missing shutdown command");
await server.StopAsync();
