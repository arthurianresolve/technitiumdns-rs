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
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ClientConnection;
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
int? scopeView = spec.TryGetProperty("signed_scope_view", out var selectedScopeView)
    ? selectedScopeView.GetInt32() : null;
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
int plannedDelayMs = 0;
if (spec.TryGetProperty("queries", out var plannedQueries))
{
    foreach (var query in plannedQueries.EnumerateArray())
        if (query.TryGetProperty("delay_before_ms", out var delay))
        {
            int milliseconds = delay.GetInt32();
            if (milliseconds is < 0 or > 15000)
                throw new InvalidDataException("Resolver validation delay is outside the isolated capture limit");
            plannedDelayMs = checked(plannedDelayMs + milliseconds);
        }
}
if (plannedDelayMs is < 0 or > 15000)
    throw new InvalidDataException("Resolver validation delay exceeds isolated capture limit");
if (spec.TryGetProperty("wait_before_refresh_ms", out var waitBeforeRefresh))
{
    int milliseconds = waitBeforeRefresh.GetInt32();
    if (milliseconds is < 0 or > 15000)
        throw new InvalidDataException("Signed stale pre-refresh wait is outside the isolated capture limit");
    plannedDelayMs = checked(plannedDelayMs + milliseconds);
}
using var timeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(
    scopeView.HasValue ? 20000 : 8000 + plannedDelayMs));
var endpoint = new IPEndPoint(scopeView switch {
    0 => IPAddress.Parse("127.0.0.51"),
    1 => IPAddress.Parse("127.0.0.52"),
    null => IPAddress.Loopback,
    _ => throw new InvalidDataException("Unknown signed-scope fixture view"),
}, 54058);
await using var log = new LogManager(true, config);
await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
server.Recursion = DnsServerRecursion.Allow;
server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = false;
server.ForwarderRetries = 1;
server.ForwarderTimeout = 1000;
server.DnssecValidation = !iterative || validation;
server.UdpPayloadSize = spec.GetProperty("udp_limit").GetUInt16();
bool ecsTrial = spec.TryGetProperty("case", out var caseId)
    && caseId.GetString() == "S05-ECS-001";
if (ecsTrial)
{
    server.EDnsClientSubnet = true;
    byte cap = spec.GetProperty("max_source").GetByte();
    if (spec.TryGetProperty("ecs_family", out var family) && family.GetInt32() == 6)
        server.EDnsClientSubnetIPv6PrefixLength = cap;
    else
        server.EDnsClientSubnetIPv4PrefixLength = cap;
}
if (scopeView is int view)
{
    if (!ecsTrial || !validation || iterative)
        throw new InvalidDataException("Signed-scope capture requires validated ECS forwarding");
    server.CacheZoneManager.MinimumRecordTtl = 0;
    DnsClientConnection.IPv6SourceAddresses =
        [NetworkAddress.Parse(view == 0 ? "2001:db8::22/128" : "2001:db8::23/128")];
}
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
string questionName = trial.TryGetProperty("name", out var trialName)
    ? trialName.GetString()! : spec.GetProperty("name").GetString()!;
int recordType = spec.TryGetProperty("record_type", out var requestedType) ? requestedType.GetInt32() : 1;
if (recordType is not (1 or 28))
    throw new InvalidDataException("Signed stale fixture requires an A or AAAA question");
var question = new DnsQuestionRecord(questionName, (DnsResourceRecordType)recordType, DnsClass.IN);
if (scopeView.HasValue)
    await ResolverSignedEcsScopes.ObserveAsync(server, questionName, timeout.Token);
else if (stale)
{
    var signedStale = await ResolverSignedStale.CaptureAsync(spec, trial, server, question, client, endpoint,
        config, peerTrace, timeout.Token);
    Console.WriteLine(JsonSerializer.Serialize(signedStale));
}
else
{
    foreach (var query in spec.GetProperty("queries").EnumerateArray())
    {
        if (query.TryGetProperty("delay_before_ms", out var delay))
            await Task.Delay(delay.GetInt32(), timeout.Token);
        string? sourceAddress = query.TryGetProperty("client_source", out var source)
            ? source.GetString() : null;
        if (sourceAddress is not null and not ("127.0.0.31" or "127.0.0.32"))
            throw new InvalidDataException("Resolver validation client source is outside the isolated fixture");
        using UdpClient? sourcedClient = sourceAddress is null ? null
            : new UdpClient(new IPEndPoint(IPAddress.Parse(sourceAddress), 0));
        if (sourcedClient is not null)
        {
            sourcedClient.Connect(endpoint);
        }
        bool clientDo = !query.TryGetProperty("do", out var dnssecOk) || dnssecOk.GetBoolean();
        bool clientEdns = !query.TryGetProperty("edns", out var useEdns) || useEdns.GetBoolean();
        EDnsOption[]? clientOptions = trial.TryGetProperty("client_unknown_edns", out var unknown)
            ? [new EDnsOption((EDnsOptionCode)unknown.GetProperty("code").GetUInt16(),
                new EDnsUnknownOptionData(Convert.FromHexString(unknown.GetProperty("data_hex").GetString()!)))]
            : null;
        if (query.TryGetProperty("client_ecs", out var ecs))
        {
            if (!ecsTrial || !clientEdns || clientOptions is not null)
                throw new InvalidDataException("Invalid validation ECS client fixture");
            IPAddress address = IPAddress.Parse(ecs.GetProperty("address").GetString()!);
            byte[] octets = address.GetAddressBytes();
            bool synthetic = octets is [198, 51, 100 or 101, _]
                or [0x20, 0x01, 0x0d, 0xb8, ..];
            byte clientPrefix = ecs.GetProperty("source").GetByte();
            if (!synthetic || clientPrefix != octets.Length * 8)
                throw new InvalidDataException("Validation ECS address is outside the synthetic fixture");
            clientOptions = EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(clientPrefix, 0, address);
        }
        var request = new DnsDatagram(id++, false, DnsOpcode.StandardQuery, false, false, true, false,
            false, query.GetProperty("cd").GetBoolean(), DnsResponseCode.NoError, [question],
            udpPayloadSize: clientEdns ? server.UdpPayloadSize : (ushort)0,
            ednsFlags: clientEdns && clientDo ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None,
            options: clientOptions);
        var exchange = await ValidationExchange.QueryAsync(sourcedClient ?? client, endpoint, request, timeout.Token);
        await Task.Delay(observationMs, timeout.Token);
        string phase = query.GetProperty("phase").GetString()!;
        int peerQueries = File.ReadLines(peerTrace).Count();
        object observation = spec.TryGetProperty("record_authorities", out var recordAuthorities)
            && recordAuthorities.GetBoolean()
            ? exchange.ObserveNegative(phase, peerQueries)
            : exchange.Observe(phase, peerQueries);
        if (sourcedClient is null && !ecsTrial)
            Console.WriteLine(JsonSerializer.Serialize(observation));
        else
        {
            var row = JsonSerializer.SerializeToNode(observation)!.AsObject();
            if (sourcedClient is not null)
                row["client_source"] = ((IPEndPoint)sourcedClient.Client.LocalEndPoint!).Address.ToString();
            if (ecsTrial)
            {
                var cached = server.CacheZoneManager.Query(request);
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
                    proof = cachedAnswer?.DnssecStatus.ToString(),
                });
            }
            Console.WriteLine(row.ToJsonString());
        }
    }
}
if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Excluded advisory dependency loaded");
