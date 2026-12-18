// Bounded, development-only original-server same-key waiter observation.
using System.Diagnostics;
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

string? netns = new FileInfo("/proc/self/ns/net").LinkTarget;
if (args.Length != 5 || netns is null || netns == args[0])
    throw new ArgumentException("Run through the isolated waiter-cap harness");
CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from waiter capture") : null;

using var manifest = JsonDocument.Parse(File.ReadAllText(args[1]));
using var commonReference = JsonDocument.Parse(File.ReadAllText(args[2]));
using var inputs = JsonDocument.Parse(File.ReadAllText(args[3]));
var spec = inputs.RootElement;
if (spec.GetProperty("case").GetString() != "S05-WAITER-CAP" ||
    spec.GetProperty("same_key_callers").GetInt32() != 3)
    throw new InvalidDataException("Wrong bounded waiter fixture");
var pins = manifest.RootElement.GetProperty("build_sha256");
var common = commonReference.RootElement.GetProperty("provenance").GetProperty("assemblies")
    .EnumerateArray().Single(row => row.GetProperty("identity").GetString()!
        .StartsWith("DnsServerCore.ApplicationCommon, ", StringComparison.Ordinal));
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
string name = spec.GetProperty("name").GetString()!;
ushort firstId = spec.GetProperty("first_id").GetUInt16();
ushort limit = spec.GetProperty("udp_limit").GetUInt16();
uint ttl = spec.GetProperty("ttl").GetUInt32();
var answerAddress = IPAddress.Parse(spec.GetProperty("answer").GetString()!);
int holdMs = spec.GetProperty("hold_ms").GetInt32();
int quietMs = spec.GetProperty("quiet_ms").GetInt32();
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
using var upstream = new UdpClient(peerEndpoint);
using (var observer = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
{
    byte[] marker = [0x73, 0x30, 0x35, 0x77, 0x61, 0x69, 0x74];
    await observer.SendAsync(marker, peerEndpoint, timeout.Token);
    var observed = await upstream.ReceiveAsync(timeout.Token);
    if (!observed.Buffer.AsSpan().SequenceEqual(marker) ||
        !observed.RemoteEndPoint.Equals(observer.Client.LocalEndPoint))
        throw new InvalidDataException("Waiter peer observer control failed");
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
if (Environment.ProcessorCount != 1)
    throw new InvalidDataException("Waiter reference requires one affinity-limited processor");
server.MaxConcurrentResolutionsPerCore = 1;
await server.StartAsync(true);
Console.WriteLine(JsonSerializer.Serialize(new {
    process = Environment.ProcessId, runtime = Environment.Version.ToString(),
    culture = CultureInfo.CurrentCulture.Name, assemblies,
    netns, parent_netns = args[0],
    path = spec.GetProperty("path").GetString(), case_id = spec.GetProperty("case").GetString(),
    peer_observer_control = true, processors = Environment.ProcessorCount,
    active_limit = TaskPoolProperty("MaximumConcurrencyLevel"),
    queue_limit = TaskPoolProperty("QueueSize"), hold_ms = holdMs, quiet_ms = quietMs,
}));

var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
using var first = Client();
using var second = Client();
using var third = Client();
UdpClient[] clients = [first, second, third];
var queries = new List<string>();
for (int index = 0; index < clients.Length; index++)
{
    var request = new DnsDatagram(checked((ushort)(firstId + index)), false,
        DnsOpcode.StandardQuery, false, false, true, false, false, false,
        DnsResponseCode.NoError, [question], udpPayloadSize: limit);
    byte[] wire = Wire(request);
    queries.Add(Convert.ToHexStringLower(wire));
    await clients[index].SendAsync(wire, timeout.Token);
}
var peerRequest = await upstream.ReceiveAsync(timeout.Token);
var peerQuery = Read(peerRequest.Buffer);
if (!peerRequest.RemoteEndPoint.Address.Equals(IPAddress.Loopback) || peerQuery.IsResponse ||
    !peerQuery.RecursionDesired || peerQuery.CheckingDisabled || peerQuery.DnssecOk ||
    peerQuery.Question.Count != 1 || !peerQuery.Question[0].Equals(question))
    throw new InvalidDataException("Unexpected waiter peer request");

long heldAt = Stopwatch.GetTimestamp();
await Task.Delay(holdMs, timeout.Token);
var held = new {
    task_map_count = PendingWorkers(), queue_count = QueueOccupancy(),
    client_sockets_without_reply = clients.Count(client => client.Client.Available == 0),
    additional_peer_datagrams = upstream.Client.Available > 0,
    elapsed_ms = (int)Stopwatch.GetElapsedTime(heldAt).TotalMilliseconds,
};
var record = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN,
    ttl, new DnsARecordData(answerAddress));
var peerResponse = new DnsDatagram(peerQuery.Identifier, true, DnsOpcode.StandardQuery,
    false, false, true, true, false, false, DnsResponseCode.NoError,
    peerQuery.Question, [record], udpPayloadSize: limit);
byte[] responseWire = Wire(peerResponse);
await upstream.SendAsync(responseWire, peerRequest.RemoteEndPoint, timeout.Token);
var replies = await Task.WhenAll(clients.Select((client, index) =>
    Receive(client, checked((ushort)(firstId + index)), name, listen, timeout.Token)));

using var warmClient = Client();
ushort warmId = checked((ushort)(firstId + clients.Length));
byte[] warmQuery = Wire(new DnsDatagram(warmId, false, DnsOpcode.StandardQuery,
    false, false, true, false, false, false, DnsResponseCode.NoError,
    [question], udpPayloadSize: limit));
await warmClient.SendAsync(warmQuery, timeout.Token);
var warmReply = await Receive(warmClient, warmId, name, listen, timeout.Token);
await Task.Delay(quietMs, timeout.Token);
int latePeerDatagrams = 0;
while (upstream.Client.Available > 0)
{
    await upstream.ReceiveAsync(timeout.Token);
    latePeerDatagrams++;
}
int tasksAfter = PendingWorkers();
int queueAfter = QueueOccupancy();
var cacheEntries = server.CacheZoneManager.TotalEntries;
await server.StopAsync();
if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly =>
    assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Excluded advisory dependency loaded");
foreach (var item in new[] { typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly,
    Assembly.Load("DnsServerCore.ApplicationCommon") })
{
    var expected = assemblies.Single(row => row.identity == item.FullName);
    string digest = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(item.Location)));
    if (digest != expected.sha256)
        throw new InvalidDataException($"Loaded waiter reference assembly changed: {item.FullName}");
}
Console.WriteLine(JsonSerializer.Serialize(new {
    case_id = spec.GetProperty("case").GetString(), client_queries = queries,
    peer_query_hex = Convert.ToHexStringLower(peerRequest.Buffer),
    peer_response_hex = Convert.ToHexStringLower(responseWire),
    peer_requester = peerRequest.RemoteEndPoint.ToString(), held, replies,
    warm_query_hex = Convert.ToHexStringLower(warmQuery), warm_reply = warmReply,
    late_peer_datagrams = latePeerDatagrams, tasks_after = tasksAfter,
    queue_after = queueAfter, cache_entries = cacheEntries,
}));

UdpClient Client()
{
    var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
    client.Connect(listen);
    return client;
}

int TaskPoolProperty(string property)
{
    const BindingFlags flags = BindingFlags.Instance | BindingFlags.NonPublic;
    var pool = typeof(DnsServer).GetField("_resolverTaskPool", flags)!.GetValue(server)!;
    return (int)pool.GetType().GetProperty(property)!.GetValue(pool)!;
}

int PendingWorkers()
{
    const BindingFlags flags = BindingFlags.Instance | BindingFlags.NonPublic;
    var tasks = typeof(DnsServer).GetField("_resolverTasks", flags)!.GetValue(server)!;
    return (int)tasks.GetType().GetProperty("Count")!.GetValue(tasks)!;
}

int QueueOccupancy()
{
    const BindingFlags flags = BindingFlags.Instance | BindingFlags.NonPublic;
    var pool = typeof(DnsServer).GetField("_resolverTaskPool", flags)!.GetValue(server)!;
    var channel = pool.GetType().GetField("_channel", flags)!.GetValue(pool)!;
    var reader = channel.GetType().GetProperty("Reader")!.GetValue(channel)!;
    return (int)reader.GetType().GetProperty("Count")!.GetValue(reader)!;
}

static async Task<object> Receive(UdpClient client, ushort id, string name,
    IPEndPoint listen, CancellationToken token)
{
    string? hex = null;
    try
    {
        var packet = await client.ReceiveAsync(token);
        hex = Convert.ToHexStringLower(packet.Buffer);
        var reply = Read(packet.Buffer);
        if (!packet.RemoteEndPoint.Equals(listen) || !reply.IsResponse ||
            reply.Identifier != id || reply.Question.Count != 1 ||
            !reply.Question[0].Name.Equals(name, StringComparison.OrdinalIgnoreCase))
            return new { kind = "uncorrelated", id, wire_hex = hex };
        return new { kind = "response", id, wire_hex = hex };
    }
    catch (Exception error) when (error is not OutOfMemoryException)
    {
        return new { kind = "error", id, category = error.GetType().Name,
            wire_hex = hex };
    }
}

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
        throw new InvalidDataException("Unconsumed waiter packet bytes");
    return packet;
}
