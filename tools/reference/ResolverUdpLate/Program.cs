// Development-only original-server injection into an active UDP forwarder query.
using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

if (args.Length != 5 || new FileInfo("/proc/self/ns/net").LinkTarget == args[0])
    throw new ArgumentException("Run through the isolated UDP injection harness");
CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from UDP injection capture") : null;

using var manifest = JsonDocument.Parse(File.ReadAllText(args[1]));
using var commonReference = JsonDocument.Parse(File.ReadAllText(args[2]));
using var inputs = JsonDocument.Parse(File.ReadAllText(args[3]));
var spec = inputs.RootElement;
if (spec.GetProperty("case").GetString() != "S05-SHARING-002")
    throw new InvalidDataException("Wrong late-UDP injection fixture");
var pins = manifest.RootElement.GetProperty("build_sha256");
var common = commonReference.RootElement.GetProperty("provenance").GetProperty("assemblies").EnumerateArray()
    .Single(row => row.GetProperty("identity").GetString()!.StartsWith("DnsServerCore.ApplicationCommon, ", StringComparison.Ordinal));
var assemblies = new[] { typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly,
    Assembly.Load("DnsServerCore.ApplicationCommon") }
    .Select(assembly =>
    {
        string name = assembly.GetName().Name!;
        string digest = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
        string? expected = name == "DnsServerCore.ApplicationCommon"
            ? common.GetProperty("sha256").GetString() : pins.GetProperty(name).GetString();
        if (digest != expected)
            throw new InvalidDataException($"Reference assembly digest mismatch: {name}");
        return new { identity = assembly.FullName, sha256 = digest };
    }).ToArray();

var listen = IPEndPoint.Parse(spec.GetProperty("listen").GetString()!);
var peerEndpoint = IPEndPoint.Parse(spec.GetProperty("peer").GetString()!);
ushort firstId = spec.GetProperty("first_id").GetUInt16();
ushort udpLimit = spec.GetProperty("udp_limit").GetUInt16();
uint ttl = spec.GetProperty("ttl").GetUInt32();
int observationMs = spec.GetProperty("observation_ms").GetInt32();
int gapMs = spec.GetProperty("injection_gap_ms").GetInt32();
var oldAddress = IPAddress.Parse(spec.GetProperty("old_address").GetString()!);
var freshAddress = IPAddress.Parse(spec.GetProperty("fresh_address").GetString()!);
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
using var upstream = new UdpClient(peerEndpoint);
using (var observer = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
{
    byte[] marker = [0x73, 0x30, 0x35, 0x75, 0x64, 0x70];
    await observer.SendAsync(marker, peerEndpoint, timeout.Token);
    var observed = await upstream.ReceiveAsync(timeout.Token);
    if (!observed.Buffer.AsSpan().SequenceEqual(marker) ||
        !observed.RemoteEndPoint.Equals(observer.Client.LocalEndPoint))
        throw new InvalidDataException("UDP peer observer control failed");
}

await using var log = new LogManager(true, args[4]);
await using var server = new DnsServer(args[4], args[4], listen, log, "fixture.example");
server.Recursion = DnsServerRecursion.Allow;
server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
server.EDnsClientSubnet = false;
server.ClientTimeout = spec.GetProperty("client_timeout_ms").GetInt32();
server.ForwarderTimeout = spec.GetProperty("forwarder_timeout_ms").GetInt32();
server.ForwarderRetries = 1;
server.UdpPayloadSize = udpLimit;
server.Forwarders = [new NameServerAddress(peerEndpoint)];
await server.StartAsync(true);
Console.WriteLine(JsonSerializer.Serialize(new {
    process = Environment.ProcessId, runtime = Environment.Version.ToString(),
    culture = CultureInfo.CurrentCulture.Name, assemblies,
    path = spec.GetProperty("path").GetString(), case_id = spec.GetProperty("case").GetString(),
    peer_observer_control = true, forwarder_peer = peerEndpoint.ToString(),
    observation_ms = observationMs,
}));

int scenarioIndex = 0;
foreach (var scenario in spec.GetProperty("scenarios").EnumerateArray())
{
    string scenarioId = scenario.GetProperty("id").GetString()!;
    string name = scenario.GetProperty("name").GetString()!;
    ushort clientId = checked((ushort)(firstId + scenarioIndex++));
    var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
    using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
    client.Connect(listen);
    var request = new DnsDatagram(clientId, false, DnsOpcode.StandardQuery,
        false, false, true, false, false, false, DnsResponseCode.NoError,
        [question], udpPayloadSize: udpLimit);
    byte[] clientQuery = Wire(request);
    await client.SendAsync(clientQuery, timeout.Token);
    var held = await upstream.ReceiveAsync(timeout.Token);
    var peerQuery = Read(held.Buffer);
    if (!held.RemoteEndPoint.Address.Equals(IPAddress.Loopback) || peerQuery.IsResponse ||
        !peerQuery.RecursionDesired || peerQuery.CheckingDisabled || peerQuery.DnssecOk ||
        peerQuery.Question.Count != 1 || !peerQuery.Question.Single().Equals(question))
        throw new InvalidDataException($"Unexpected upstream question in {scenarioId}");

    byte[] Answer(ushort id, IPAddress address) => Wire(new DnsDatagram(
        id, true, DnsOpcode.StandardQuery, false, false, peerQuery.RecursionDesired,
        true, false, false, DnsResponseCode.NoError, peerQuery.Question,
        [new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN,
            ttl, new DnsARecordData(address))], udpPayloadSize: udpLimit));
    ushort wrongId = unchecked((ushort)(peerQuery.Identifier - 1));
    var injections = new List<object>();
    foreach (var injection in scenario.GetProperty("injections").EnumerateArray())
    {
        string kind = injection.GetString()!;
        byte[] wire = kind switch
        {
            "full_wrong_id" => Answer(wrongId, oldAddress),
            "three_byte_wrong_id" => [0, 0, 0xff],
            "one_byte" => [0xff],
            _ => throw new InvalidDataException($"Unknown injection {kind}"),
        };
        if (kind == "three_byte_wrong_id")
            BinaryPrimitives.WriteUInt16BigEndian(wire.AsSpan(), wrongId);
        await upstream.SendAsync(wire, held.RemoteEndPoint, timeout.Token);
        injections.Add(new { kind, wire_hex = Hex(wire) });
        if (gapMs > 0)
            await Task.Delay(gapMs, timeout.Token);
    }
    await Task.Delay(observationMs, timeout.Token);
    bool earlyClient = client.Client.Poll(0, SelectMode.SelectRead);
    bool earlyPeer = upstream.Client.Poll(0, SelectMode.SelectRead);
    Console.WriteLine(JsonSerializer.Serialize(new {
        stage = "before_correlated_release", scenario = scenarioId,
        early_client_reply = earlyClient, early_peer_request = earlyPeer,
    }));
    if (earlyPeer)
        throw new InvalidDataException($"Additional upstream query before correlated release in {scenarioId}");
    UdpReceiveResult? earlyReceived = earlyClient
        ? await client.ReceiveAsync(timeout.Token) : null;

    byte[] correct = Answer(peerQuery.Identifier, freshAddress);
    await upstream.SendAsync(correct, held.RemoteEndPoint, timeout.Token);
    var received = earlyReceived ?? await client.ReceiveAsync(timeout.Token);
    var response = Read(received.Buffer);
    if (!received.RemoteEndPoint.Equals(listen) || !response.IsResponse ||
        response.Identifier != clientId || response.Question.Count != 1 ||
        !response.Question.Single().Equals(question))
        throw new InvalidDataException($"Uncorrelated client reply in {scenarioId}");
    await Task.Delay(observationMs, timeout.Token);
    bool lateClient = client.Client.Poll(0, SelectMode.SelectRead);
    bool latePeer = upstream.Client.Poll(0, SelectMode.SelectRead);
    var cacheRecords = new List<DnsResourceRecord>();
    server.CacheZoneManager.ListAllRecords(name, cacheRecords);
    var cache = cacheRecords.Where(record =>
        record.Name.TrimEnd('.').Equals(name, StringComparison.OrdinalIgnoreCase))
        .Select(record => new { owner = record.Name, type = (int)record.Type,
            ttl = record.TTL, data = record.RDATA.ToString() }).ToArray();
    Console.WriteLine(JsonSerializer.Serialize(new {
        @case = spec.GetProperty("case").GetString(), scenario = scenarioId,
        client_query_hex = Hex(clientQuery), peer_query_hex = Hex(held.Buffer),
        peer_requester = held.RemoteEndPoint.ToString(), injections,
        correct_peer_response_hex = Hex(correct), client_response_hex = Hex(received.Buffer),
        client_reply_stage = earlyReceived.HasValue ? "before_correlated_release" : "after_correlated_release",
        client_reply_rcode = (int)response.RCODE,
        early_client_reply = earlyClient, early_peer_request = earlyPeer,
        late_client_reply = lateClient, late_peer_request = latePeer,
        peer_requests = 1, cache_records = cache,
        exception_category_observed = response.RCODE == DnsResponseCode.ServerFailure,
    }));
}
await server.StopAsync();
if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Excluded advisory dependency loaded");
foreach (var item in new[] { typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly,
    Assembly.Load("DnsServerCore.ApplicationCommon") })
{
    var expected = assemblies.Single(row => row.identity == item.FullName);
    string digest = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(item.Location)));
    if (digest != expected.sha256)
        throw new InvalidDataException($"Reference loaded assembly changed: {item.FullName}");
}

static string Hex(byte[] data) => Convert.ToHexStringLower(data);

static byte[] Wire(DnsDatagram packet)
{
    using var output = new MemoryStream();
    packet.WriteTo(output);
    return output.ToArray();
}

static DnsDatagram Read(byte[] data)
{
    using var input = new MemoryStream(data);
    var packet = DnsDatagram.ReadFrom(input);
    if (input.Position != input.Length)
        throw new InvalidDataException("Unconsumed UDP injection packet bytes");
    return packet;
}
