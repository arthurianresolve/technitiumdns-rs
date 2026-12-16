using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using Org.BouncyCastle.Crypto.Signers;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

if (args.Length != 7 || new FileInfo("/proc/self/ns/net").LinkTarget == args[0])
    throw new ArgumentException("Run via the isolated resolver validation harness");
CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from resolver validation capture") : null;

using var manifest = JsonDocument.Parse(File.ReadAllText(args[1]));
using var commonReference = JsonDocument.Parse(File.ReadAllText(args[2]));
using var inputs = JsonDocument.Parse(File.ReadAllText(args[3]));
var spec = inputs.RootElement;
bool iterative = spec.TryGetProperty("iterative", out var iteration) && iteration.GetBoolean();
var trial = spec.GetProperty("trials")[int.Parse(args[4], CultureInfo.InvariantCulture)];
string scenario = trial.GetProperty("scenario").GetString()!;
bool validation = trial.GetProperty("validation").GetBoolean();
string config = args[5];
string peerTrace = args[6];
var pins = manifest.RootElement.GetProperty("build_sha256");
var common = commonReference.RootElement.GetProperty("provenance").GetProperty("assemblies").EnumerateArray()
    .Single(row => row.GetProperty("identity").GetString()!.StartsWith("DnsServerCore.ApplicationCommon, ", StringComparison.Ordinal));
var types = new[] { typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly,
    Assembly.Load("DnsServerCore.ApplicationCommon"), typeof(Ed25519Signer).Assembly };
var assemblies = types.Select(assembly =>
{
    string name = assembly.GetName().Name!;
    string sha256 = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
    string? expected = name switch
    {
        "DnsServerCore.ApplicationCommon" => common.GetProperty("sha256").GetString(),
        "BouncyCastle.Cryptography" => spec.GetProperty("bouncy_castle_sha256").GetString(),
        _ => pins.GetProperty(name).GetString(),
    };
    if (sha256 != expected)
        throw new InvalidDataException($"Reference assembly digest mismatch: {name}");
    return new { identity = assembly.FullName, sha256 };
}).ToArray();

// Only the isolated iterative fixture supplies a synthetic named.root.
if (iterative)
    await DnsClient.ReloadRootHintsAsync();
DnsClient.ReloadRootTrustAnchors();
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
await using var log = new LogManager(true, config);
await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
server.Recursion = DnsServerRecursion.Allow;
server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = false;
server.ForwarderRetries = 1;
server.ForwarderTimeout = 1000;
server.DnssecValidation = !iterative || validation;
server.UdpPayloadSize = spec.GetProperty("udp_limit").GetUInt16();
bool stale = trial.TryGetProperty("release", out _);
if (stale)
    ResolverSignedStale.Configure(server, spec);
await server.StartAsync(true);
var protocol = spec.TryGetProperty("transport", out var transport) ? transport.GetString() switch
{
    "tls" => DnsTransportProtocol.Tls,
    "https" => DnsTransportProtocol.Https,
    _ => throw new InvalidDataException("Unknown validation fixture transport")
} : DnsTransportProtocol.Udp;
if (!iterative && server.AuthZoneManager.CreateForwarderZone(spec.GetProperty("zone").GetString()!, protocol,
        spec.GetProperty("peer").GetString()!, validation, DnsForwarderRecordProxyType.NoProxy, null!, 0, null!, null!, null!) is null)
    throw new InvalidOperationException("Unable to create the isolated conditional forwarder");

int observationMs = spec.GetProperty("observation_ms").GetInt32();
Console.WriteLine(JsonSerializer.Serialize(new { process = Environment.ProcessId, scenario, validation, assemblies,
    culture = CultureInfo.CurrentCulture.Name, observation_ms = observationMs }));
using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
client.Connect(endpoint);
ushort id = spec.GetProperty("first_id").GetUInt16();
var question = new DnsQuestionRecord(spec.GetProperty("name").GetString()!, DnsResourceRecordType.A, DnsClass.IN);
if (stale)
{
    var signedStale = await ResolverSignedStale.CaptureAsync(spec, trial, server, question, client, endpoint,
        config, peerTrace, timeout.Token);
    Console.WriteLine(JsonSerializer.Serialize(signedStale));
}
else
{
    foreach (var query in spec.GetProperty("queries").EnumerateArray())
    {
        var request = new DnsDatagram(id++, false, DnsOpcode.StandardQuery, false, false, true, false,
            false, query.GetProperty("cd").GetBoolean(), DnsResponseCode.NoError, [question],
            udpPayloadSize: server.UdpPayloadSize, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
        var exchange = await ValidationExchange.QueryAsync(client, endpoint, request, timeout.Token);
        await Task.Delay(observationMs, timeout.Token);
        Console.WriteLine(JsonSerializer.Serialize(exchange.Observe(query.GetProperty("phase").GetString()!, File.ReadLines(peerTrace).Count())));
    }
}
if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Excluded advisory dependency loaded");
