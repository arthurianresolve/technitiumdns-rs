// Development-only original-server negative cache admission probe.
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
    throw new ArgumentException("Run through the isolated negative-admission harness");
CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from negative-admission capture") : null;

using var manifest = JsonDocument.Parse(File.ReadAllText(args[1]));
using var commonReference = JsonDocument.Parse(File.ReadAllText(args[2]));
using var inputs = JsonDocument.Parse(File.ReadAllText(args[3]));
var spec = inputs.RootElement;
if (spec.GetProperty("case").GetString() != "S05-STALE-001")
    throw new InvalidDataException("Wrong negative-admission fixture");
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
ushort limit = spec.GetProperty("udp_limit").GetUInt16();
uint soaTtl = spec.GetProperty("soa_ttl").GetUInt32();
uint soaMinimum = spec.GetProperty("soa_minimum").GetUInt32();
int observationMs = spec.GetProperty("observation_ms").GetInt32();
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
using var upstream = new UdpClient(peerEndpoint);
using (var observer = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
{
    byte[] marker = [0x73, 0x30, 0x35, 0x6e, 0x65, 0x67];
    await observer.SendAsync(marker, peerEndpoint, timeout.Token);
    var observed = await upstream.ReceiveAsync(timeout.Token);
    if (!observed.Buffer.AsSpan().SequenceEqual(marker) ||
        !observed.RemoteEndPoint.Equals(observer.Client.LocalEndPoint))
        throw new InvalidDataException("Negative-admission peer observer control failed");
}

await using var log = new LogManager(true, args[4]);
await using var server = new DnsServer(args[4], args[4], listen, log, "fixture.example");
server.Recursion = DnsServerRecursion.Allow;
server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
server.EDnsClientSubnet = false;
server.ClientTimeout = spec.GetProperty("client_timeout_ms").GetInt32();
server.ForwarderTimeout = spec.GetProperty("forwarder_timeout_ms").GetInt32();
server.ForwarderRetries = 1;
server.UdpPayloadSize = limit;
server.Forwarders = [new NameServerAddress(peerEndpoint)];
server.CacheZoneManager.MinimumRecordTtl = 0;
await server.StartAsync(true);
Console.WriteLine(JsonSerializer.Serialize(new {
    process = Environment.ProcessId, runtime = Environment.Version.ToString(),
    culture = CultureInfo.CurrentCulture.Name, assemblies,
    path = spec.GetProperty("path").GetString(), case_id = spec.GetProperty("case").GetString(),
    peer_observer_control = true, forwarder_peer = peerEndpoint.ToString(),
    initial_cache_entries = server.CacheZoneManager.TotalEntries,
    observation_ms = observationMs,
}));

var pendingPeer = upstream.ReceiveAsync(timeout.Token).AsTask();
int clientIndex = 0;
foreach (var scenario in spec.GetProperty("scenarios").EnumerateArray())
{
    string scenarioId = scenario.GetProperty("id").GetString()!;
    string name = scenario.GetProperty("name").GetString()!;
    string owner = scenario.GetProperty("soa_owner").GetString()!;
    string ede = scenario.GetProperty("ede").GetString()!;
    var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
    foreach (string phase in new[] { "cold", "warm" })
    {
        ushort clientId = checked((ushort)(firstId + clientIndex++));
        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        client.Connect(listen);
        byte[] query = Wire(new DnsDatagram(clientId, false, DnsOpcode.StandardQuery,
            false, false, true, false, false, false, DnsResponseCode.NoError,
            [question], udpPayloadSize: limit));
        await client.SendAsync(query, timeout.Token);
        var clientTask = client.ReceiveAsync(timeout.Token).AsTask();
        var peers = new List<object>();
        while (!clientTask.IsCompleted)
        {
            var winner = await Task.WhenAny(clientTask, pendingPeer);
            if (winner == clientTask && !pendingPeer.IsCompleted)
                break;
            var held = await pendingPeer;
            var peerQuery = Read(held.Buffer);
            if (peers.Count >= 3 || !held.RemoteEndPoint.Address.Equals(IPAddress.Loopback) ||
                peerQuery.IsResponse || peerQuery.Question.Count != 1 ||
                !peerQuery.Question.Single().Equals(question))
                throw new InvalidDataException($"Unexpected negative-admission peer work in {scenarioId}/{phase}");
            byte[] answer = Negative(peerQuery, owner, ede);
            await upstream.SendAsync(answer, held.RemoteEndPoint, timeout.Token);
            peers.Add(new { requester = held.RemoteEndPoint.ToString(),
                query_hex = Hex(held.Buffer), response_hex = Hex(answer) });
            pendingPeer = upstream.ReceiveAsync(timeout.Token).AsTask();
        }
        var received = await clientTask;
        var response = Read(received.Buffer);
        if (!received.RemoteEndPoint.Equals(listen) || !response.IsResponse ||
            response.Identifier != clientId || response.Question.Count != 1 ||
            !response.Question.Single().Equals(question))
            throw new InvalidDataException($"Uncorrelated negative-admission client reply in {scenarioId}/{phase}");
        await Task.Delay(observationMs, timeout.Token);
        bool latePeer = pendingPeer.IsCompleted;
        var cacheRecords = new List<DnsResourceRecord>();
        server.CacheZoneManager.ListAllRecords(name, cacheRecords);
        var cache = cacheRecords.Where(record =>
            record.Name.TrimEnd('.').Equals(name, StringComparison.OrdinalIgnoreCase))
            .Select(record => new { owner = record.Name, type = (int)record.Type,
                ttl = record.TTL, data = record.RDATA.ToString() }).ToArray();
        Console.WriteLine(JsonSerializer.Serialize(new {
            @case = spec.GetProperty("case").GetString(), scenario = scenarioId, phase,
            client_query_hex = Hex(query), client_response_hex = Hex(received.Buffer),
            client_rcode = (int)response.RCODE, peer = peers, peer_requests = peers.Count,
            late_peer_request = latePeer, cache_entries = server.CacheZoneManager.TotalEntries,
            cache_records = cache,
        }));
        if (latePeer)
            throw new InvalidDataException($"Late negative-admission peer work in {scenarioId}/{phase}");
    }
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

byte[] Negative(DnsDatagram request, string owner, string ede)
{
    DnsResourceRecord[] authority = [new DnsResourceRecord(owner, DnsResourceRecordType.SOA,
        DnsClass.IN, soaTtl, new DnsSOARecordData($"ns.{owner}", $"hostmaster.{owner}",
            1, 60, 60, 600, soaMinimum))];
    var answer = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery,
        false, false, request.RecursionDesired, true, false, false,
        DnsResponseCode.NxDomain, request.Question, [], authority, udpPayloadSize: limit);
    byte[] wire = Wire(answer);
    if (ede == "none")
        return wire;
    if (ede != "one_byte")
        throw new InvalidDataException($"Unknown negative-admission EDE mode {ede}");
    byte[] emptyOpt = [0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0];
    if (!wire.AsSpan(wire.Length - emptyOpt.Length).SequenceEqual(emptyOpt))
        throw new InvalidDataException("Negative-admission OPT layout changed");
    wire[^1] = 5;
    return [..wire, 0, 15, 0, 1, 0];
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
        throw new InvalidDataException("Unconsumed negative-admission packet bytes");
    return packet;
}
