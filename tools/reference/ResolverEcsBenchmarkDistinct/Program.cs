// Development-only capture of the pinned daemon's private-source ECS decisions.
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

if (args.Length != 5 || new FileInfo("/proc/self/ns/net").LinkTarget == args[0])
    throw new ArgumentException("Run through the isolated resolver ECS distinct-answer harness");
CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from distinct-answer capture") : null;

using var manifest = JsonDocument.Parse(File.ReadAllText(args[1]));
using var commonReference = JsonDocument.Parse(File.ReadAllText(args[2]));
using var inputs = JsonDocument.Parse(File.ReadAllText(args[3]));
var spec = inputs.RootElement;
if (spec.GetProperty("case").GetString() != "S05-ECS-001")
    throw new InvalidDataException("Distinct-answer capture requires S05-ECS-001");
var scenario = spec;
string scenarioName = spec.GetProperty("scenario").GetString()!;
string config = args[4];
var pins = manifest.RootElement.GetProperty("build_sha256");
var common = commonReference.RootElement.GetProperty("provenance").GetProperty("assemblies").EnumerateArray()
    .Single(row => row.GetProperty("identity").GetString()!.StartsWith("DnsServerCore.ApplicationCommon, ", StringComparison.Ordinal));
var assemblies = new[] { typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly,
    Assembly.Load("DnsServerCore.ApplicationCommon"), typeof(Ed25519Signer).Assembly }
    .Select(assembly =>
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

string name = spec.GetProperty("name").GetString()!;
var peerAnswers = spec.GetProperty("answers_by_peer_ecs");
uint ttl = spec.GetProperty("ttl").GetUInt32();
ushort limit = spec.GetProperty("udp_limit").GetUInt16();
ushort firstId = spec.GetProperty("first_id").GetUInt16();
byte maximum = spec.GetProperty("max_source").GetByte();
int observationMs = spec.GetProperty("observation_ms").GetInt32();
var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
var peerEndpoint = new IPEndPoint(IPAddress.Parse("127.0.0.11"), 53011);
using var peer = new UdpClient(peerEndpoint);
using var control = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
control.Connect(peerEndpoint);

await using var log = new LogManager(true, config);
await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
server.Recursion = DnsServerRecursion.Allow;
server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
server.EDnsClientSubnet = true;
server.EDnsClientSubnetIPv4PrefixLength = maximum;
server.ForwarderRetries = 1;
server.ForwarderTimeout = server.ClientTimeout = 1000;
server.UdpPayloadSize = limit;
server.Forwarders = [new NameServerAddress(peerEndpoint)];
await server.StartAsync(true);

byte[] marker = [0x73, 0x35, 0x70];
await control.SendAsync(marker, timeout.Token);
var observed = await peer.ReceiveAsync(timeout.Token);
if (!observed.Buffer.AsSpan().SequenceEqual(marker) ||
    !observed.RemoteEndPoint.Equals(control.Client.LocalEndPoint))
    throw new InvalidDataException("Distinct-answer peer observer control failed");

Console.WriteLine(JsonSerializer.Serialize(new {
    process = Environment.ProcessId, runtime = Environment.Version.ToString(),
    culture = CultureInfo.CurrentCulture.Name, assemblies,
    path = "DnsServer UDP/Forwarder", case_id = spec.GetProperty("case").GetString(),
    scenario = scenarioName, peer_observer_control = true,
    ecs_enabled = server.EDnsClientSubnet, max_source = server.EDnsClientSubnetIPv4PrefixLength,
    forwarder_peer = peerEndpoint.ToString(), observation_ms = observationMs,
}));

var pendingPeer = peer.ReceiveAsync(timeout.Token).AsTask();
var exchanges = new List<object>();
var peerRows = new List<object>();
var clientSources = scenario.GetProperty("client_sources").EnumerateArray().Select(value => value.GetString()!).ToArray();
for (int index = 0; index < clientSources.Length; index++)
{
    using var client = new UdpClient(new IPEndPoint(IPAddress.Parse(clientSources[index]), 0));
    client.Connect(endpoint);
    ushort id = checked((ushort)(firstId + index));
    EDnsOption[]? options = null;
    var ecs = scenario.GetProperty("client_ecs");
    if (ecs.ValueKind != JsonValueKind.Null)
        options = EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(
            ecs.GetProperty("source").GetByte(), 0, IPAddress.Parse(ecs.GetProperty("address").GetString()!));
    var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false,
        true, false, false, false, DnsResponseCode.NoError, [question],
        udpPayloadSize: limit, options: options);
    byte[] queryBytes = Wire(request);
    await client.SendAsync(queryBytes, timeout.Token);
    var clientTask = client.ReceiveAsync(timeout.Token).AsTask();
    int before = peerRows.Count;
    while (!clientTask.IsCompleted)
    {
        if (await Task.WhenAny(clientTask, pendingPeer) == clientTask)
            break;
        var forwarded = await pendingPeer;
        if (peerRows.Count >= 8)
            throw new InvalidDataException("Unbounded distinct-answer peer work");
        var peerQuery = Read(forwarded.Buffer);
        if (peerQuery.IsResponse || peerQuery.Question.Count != 1 ||
            !peerQuery.Question.Single().Equals(question))
            throw new InvalidDataException("Distinct-answer forwarded question differs");
        var subnet = peerQuery.GetEDnsClientSubnetOption();
        string peerKey = subnet is null ? "none" : $"{subnet.Address}/{subnet.SourcePrefixLength}";
        if (!peerAnswers.TryGetProperty(peerKey, out var selectedAnswer))
            throw new InvalidDataException($"Unexpected distinct-answer peer ECS: {peerKey}");
        var answerAddress = IPAddress.Parse(selectedAnswer.GetString()!);
        var reply = new DnsDatagram(peerQuery.Identifier, true, DnsOpcode.StandardQuery,
            false, false, peerQuery.RecursionDesired, true, false, false,
            DnsResponseCode.NoError, peerQuery.Question,
            [new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, ttl,
                new DnsARecordData(answerAddress))], udpPayloadSize: limit,
            options: subnet is null ? null : EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(
                subnet.SourcePrefixLength, subnet.SourcePrefixLength, subnet.Address));
        byte[] responseBytes = Wire(reply);
        await peer.SendAsync(responseBytes, forwarded.RemoteEndPoint, timeout.Token);
        peerRows.Add(new { query_hex = Convert.ToHexStringLower(forwarded.Buffer),
            response_hex = Convert.ToHexStringLower(responseBytes),
            requester = forwarded.RemoteEndPoint.ToString() });
        pendingPeer = peer.ReceiveAsync(timeout.Token).AsTask();
    }
    var response = await clientTask;
    var parsed = Read(response.Buffer);
    if (!response.RemoteEndPoint.Equals(endpoint) || !parsed.IsResponse ||
        parsed.Identifier != id || parsed.Question.Count != 1 ||
        !parsed.Question.Single().Equals(question))
        throw new InvalidDataException("Uncorrelated distinct-answer client reply");
    exchanges.Add(new { source = ((IPEndPoint)client.Client.LocalEndPoint!).Address.ToString(),
        query_hex = Convert.ToHexStringLower(queryBytes),
        response_hex = Convert.ToHexStringLower(response.Buffer), peer_requests = peerRows.Count - before });
}
var quiet = Task.Delay(observationMs, timeout.Token);
bool latePeer = pendingPeer.IsCompleted || await Task.WhenAny(pendingPeer, quiet) != quiet;
var listed = new List<DnsResourceRecord>();
server.CacheZoneManager.ListAllRecords(name, listed);
var records = listed.Where(record => record.Type == DnsResourceRecordType.A)
    .Select(record =>
    {
        object? tag = record.Tag;
        PropertyInfo? ecsProperty = tag?.GetType().GetProperty("EDnsClientSubnet");
        return new { type = (int)record.Type,
            address = (record.RDATA as DnsARecordData)?.Address.ToString(),
            ttl = record.TTL, tag_type = tag?.GetType().FullName,
            ecs_property_present = ecsProperty is not null,
            ecs = ecsProperty?.GetValue(tag)?.ToString() };
    }).ToArray();
await server.StopAsync();
if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Excluded advisory dependency loaded");
Console.WriteLine(JsonSerializer.Serialize(new { @case = spec.GetProperty("case").GetString(),
    scenario = scenarioName, exchanges, peers = peerRows, late_peer_request = latePeer,
    cache_records = records }));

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
        throw new InvalidDataException("Unconsumed distinct-answer packet bytes");
    return packet;
}
