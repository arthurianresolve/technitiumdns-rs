// Disposable loopback host for the pinned DnsServer assemblies. The Python
// client owns the upstream socket, release order and response assertions.
using System.Net;
using Org.BouncyCastle.Crypto.Signers;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

if (args.Length != 4 || new FileInfo("/proc/self/ns/net").LinkTarget == args[0]
    || Environment.ProcessorCount != 1)
    throw new ArgumentException("Expected an isolated single-processor loopback run");

AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency") : null;
var assemblies = new[] { typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly,
    Assembly.Load("DnsServerCore.ApplicationCommon"), typeof(Ed25519Signer).Assembly }.Select(a => new {
        identity = a.FullName,
        sha256 = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(a.Location)))
    }).ToArray();
if (!JsonElement.DeepEquals(JsonSerializer.SerializeToElement(assemblies),
                            JsonDocument.Parse(File.ReadAllText(args[2])).RootElement))
    throw new InvalidDataException("Reference assemblies differ");

DnsClient.ReloadRootTrustAnchors();
var folder = Directory.GetCurrentDirectory();
var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
var peer = new IPEndPoint(IPAddress.Parse("127.0.0.12"), int.Parse(args[1]));
await using var log = new LogManager(true, folder);
await using var server = new DnsServer(folder, folder, endpoint, log, "fixture.example");
server.Recursion = DnsServerRecursion.Allow;
server.EnableBlocking = server.EnableCachePrefetch = false;
server.DnssecValidation = true;
server.ServeStale = args[3] == "outage";
server.ServeStaleMaxWaitTime = 500;
server.CacheZoneManager.MinimumRecordTtl = 0;
server.CacheZoneManager.ServeStaleTtl = 20;
server.CacheZoneManager.ServeStaleAnswerTtl = 2;
server.CacheZoneManager.ServeStaleResetTtl = 10;
server.CacheZoneManager.FailureRecordTtl = 1;
server.ClientTimeout = 2500;
server.ForwarderTimeout = 4000;
server.ForwarderRetries = 1;
server.UdpPayloadSize = 1232;
await server.StartAsync(true);
if (server.AuthZoneManager.CreateForwarderZone("", DnsTransportProtocol.Udp,
        peer.ToString(), true, DnsForwarderRecordProxyType.NoProxy, null!, 0, null!, null!, null!) is null)
    throw new InvalidDataException("Unable to create the validating forwarder");
Console.WriteLine(JsonSerializer.Serialize(new {
    pid = Environment.ProcessId, runtime = Environment.Version.ToString(), assemblies
}));
if (Console.ReadLine() != "stop") throw new InvalidDataException("Missing shutdown command");
await server.StopAsync();
if (AppDomain.CurrentDomain.GetAssemblies().Any(a => a.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Excluded advisory dependency loaded");
