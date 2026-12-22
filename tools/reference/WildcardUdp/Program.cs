using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns.Applications;
using TechnitiumLibrary.Net.Dns;

if (new FileInfo("/proc/self/ns/net").LinkTarget == args[0])
    throw new InvalidOperationException("Private network namespace required");
using var manifest = JsonDocument.Parse(File.ReadAllText(args[1]));
var hashes = new Dictionary<string, string>();
foreach (var entry in manifest.RootElement.GetProperty("build_sha256").EnumerateObject())
{
    if (entry.Name == "Runner") continue;
    var file = Path.Combine(AppContext.BaseDirectory, entry.Name + ".dll");
    var digest = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(file)));
    if (entry.Value.GetString() != digest)
        throw new InvalidDataException($"Reference assembly differs: {entry.Name}");
    hashes.Add(entry.Name, digest);
}
Console.WriteLine(JsonSerializer.Serialize(new { assemblies = hashes, runtime = Environment.Version.ToString() }));
var endpoint = IPEndPoint.Parse(args[3]);
await using var log = new LogManager(true, args[2]);
await using var server = new DnsServer(args[2], args[2], endpoint, log, "fixture.example");
server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
server.Recursion = DnsServerRecursion.Allow;
server.Forwarders = [new NameServerAddress(IPEndPoint.Parse(args[4]))];
server.ForwarderRetries = 1;
server.ForwarderTimeout = 2000;
var field = typeof(DnsApplicationManager).GetField("_dnsRequestControllers", BindingFlags.NonPublic | BindingFlags.Instance)!;
field.SetValue(server.DnsApplicationManager, new IDnsRequestController[] { new Observer() });
try
{
    await server.StartAsync(true);
}
catch (SocketException error) when (error.SocketErrorCode == SocketError.AddressAlreadyInUse)
{
    Console.Error.WriteLine("address already in use");
    return 2;
}
Console.WriteLine("ready");
if (Console.ReadLine() != "stop") throw new InvalidDataException("missing shutdown command");
await server.StopAsync();
return 0;

sealed class Observer : IDnsRequestController
{
    public Task<DnsRequestControllerAction> GetRequestActionAsync(DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol)
    {
        var local = request.Metadata.NameServer.IPEndPoint;
        Console.WriteLine(JsonSerializer.Serialize(new { id = request.Identifier, ip = local.Address.ToString(), port = local.Port }));
        return Task.FromResult(DnsRequestControllerAction.Allow);
    }
}
