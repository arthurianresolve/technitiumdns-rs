// Development-only observation of the original daemon's query log, counters and cache records.
// The linked ValidationExchange owns wire correlation; no Rust candidate results enter this runner.
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using DnsServerCore;
using DnsServerCore.Dns;
using Org.BouncyCastle.Crypto.Signers;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

if (args.Length != 7 || new FileInfo("/proc/self/ns/net").LinkTarget == args[0])
    throw new ArgumentException("Run through the isolated resolver reporting harness");
CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from resolver reporting capture") : null;

using var manifest = JsonDocument.Parse(File.ReadAllText(args[1]));
using var commonReference = JsonDocument.Parse(File.ReadAllText(args[2]));
using var inputs = JsonDocument.Parse(File.ReadAllText(args[3]));
var spec = inputs.RootElement;
if (spec.GetProperty("case").GetString() != "S05-ECS-001" || !spec.GetProperty("iterative").GetBoolean())
    throw new InvalidDataException("Reporting runner requires the frozen iterative ECS input");
int trialIndex = int.Parse(args[4], CultureInfo.InvariantCulture);
var trial = spec.GetProperty("trials")[trialIndex];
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
server.DnssecValidation = validation;
server.UdpPayloadSize = spec.GetProperty("udp_limit").GetUInt16();
await server.StartAsync(true);
server.QueryLogManager = log;
Console.WriteLine(JsonSerializer.Serialize(new { process = Environment.ProcessId, scenario, validation,
    assemblies, culture = CultureInfo.CurrentCulture.Name,
    observation_ms = spec.GetProperty("observation_ms").GetInt32(),
    query_log_enabled = ReferenceEquals(server.QueryLogManager, log) }));

ushort id = spec.GetProperty("first_id").GetUInt16();
var question = new DnsQuestionRecord(spec.GetProperty("name").GetString()!, DnsResourceRecordType.A, DnsClass.IN);
int expectedTotal = 0;
foreach (var query in spec.GetProperty("queries").EnumerateArray())
{
    string source = query.GetProperty("client_source").GetString()!;
    if (source is not ("127.0.0.31" or "127.0.0.32"))
        throw new InvalidDataException("Client source is outside the isolated fixture");
    using var client = new UdpClient(new IPEndPoint(IPAddress.Parse(source), 0));
    client.Connect(endpoint);
    var request = new DnsDatagram(id++, false, DnsOpcode.StandardQuery, false, false, true,
        false, false, query.GetProperty("cd").GetBoolean(), DnsResponseCode.NoError,
        [question], udpPayloadSize: server.UdpPayloadSize, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
    var exchange = await ValidationExchange.QueryAsync(client, endpoint, request, timeout.Token);
    expectedTotal++;
    // StatsManager updates asynchronously. A zero before processing is missing evidence, not a measured zero.
    while (server.StatsManager.TotalQueries < expectedTotal
        || server.StatsManager.TotalNoError < expectedTotal
        || server.StatsManager.TotalCached < expectedTotal - 1
        || server.StatsManager.TotalClients < expectedTotal)
        await Task.Delay(10, timeout.Token);
    await Task.Delay(spec.GetProperty("observation_ms").GetInt32(), timeout.Token);
    int peerQueries = File.ReadLines(peerTrace).Count();
    var row = JsonSerializer.SerializeToNode(exchange.Observe(query.GetProperty("phase").GetString()!, peerQueries))!.AsObject();
    row["client_source"] = ((IPEndPoint)client.Client.LocalEndPoint!).Address.ToString();
    var cacheRequest = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true,
        false, false, false, DnsResponseCode.NoError, [question], udpPayloadSize: server.UdpPayloadSize,
        ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
    var cached = server.CacheZoneManager.Query(cacheRequest);
    var cachedAnswer = cached?.Answer.FirstOrDefault(record => record.Type == DnsResourceRecordType.A);
    var cachedEcs = cached?.GetEDnsClientSubnetOption();
    row["cache_lookup"] = JsonSerializer.SerializeToNode(new
    {
        hit = cachedAnswer is not null,
        address = (cachedAnswer?.RDATA as DnsARecordData)?.Address.ToString(),
        ttl = cachedAnswer?.TTL,
        ecs_source = cachedEcs?.SourcePrefixLength,
        ecs_scope = cachedEcs?.ScopePrefixLength,
        answer_types = cached?.Answer.Select(record => (int)record.Type).ToArray() ?? [],
    });
    var listed = new List<DnsResourceRecord>();
    server.CacheZoneManager.ListAllRecords(question.Name, listed);
    row["reporting"] = JsonSerializer.SerializeToNode(new
    {
        stats = new
        {
            total_queries = server.StatsManager.TotalQueries,
            total_no_error = server.StatsManager.TotalNoError,
            total_recursive = server.StatsManager.TotalRecursive,
            total_cached = server.StatsManager.TotalCached,
            total_dropped = server.StatsManager.TotalDropped,
            total_clients = server.StatsManager.TotalClients,
        },
        cache_records = listed.Where(record => record.Type == DnsResourceRecordType.A)
            .Select(record =>
            {
                object? tag = record.Tag;
                PropertyInfo? ecsProperty = tag?.GetType().GetProperty("EDnsClientSubnet");
                return new
                {
                    type = (int)record.Type,
                    address = (record.RDATA as DnsARecordData)?.Address.ToString(),
                    tag_type = tag?.GetType().FullName,
                    ecs_property_present = ecsProperty is not null,
                    ecs = ecsProperty?.GetValue(tag)?.ToString(),
                };
            }).ToArray(),
    });
    Console.WriteLine(row.ToJsonString());
}
if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Excluded advisory dependency loaded");
