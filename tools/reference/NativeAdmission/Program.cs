using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using DnsServerCore.Dns.Applications;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using RecordType = TechnitiumLibrary.Net.Dns.ResourceRecords.DnsResourceRecordType;

if (args.Length != 4 || !OperatingSystem.IsLinux() || !args[1].StartsWith("net:[", StringComparison.Ordinal)
    || new FileInfo("/proc/self/ns/net").LinkTarget is not string current || current == args[1]
    || !File.ReadLines("/proc/net/dev").Skip(2).Select(line => line.Split(':')[0].Trim()).SequenceEqual(["lo"])
    || Directory.EnumerateFileSystemEntries(args[0]).Any())
    throw new ArgumentException("Use an empty config directory and a fresh loopback-only network namespace");

CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from admission capture") : null;
CheckAssemblies();
using var manifest = JsonDocument.Parse(File.ReadAllText(args[2]));
using var provenance = JsonDocument.Parse(File.ReadAllText(args[3]));
var hashes = manifest.RootElement.GetProperty("build_sha256");
var common = provenance.RootElement.GetProperty("provenance").GetProperty("assemblies").EnumerateArray()
    .Single(row => row.GetProperty("identity").GetString()!.StartsWith("DnsServerCore.ApplicationCommon, ", StringComparison.Ordinal));
foreach (var assembly in new[] { typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly, typeof(IDnsRequestBlockingHandler).Assembly })
{
    string name = assembly.GetName().Name!;
    string digest = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
    string? expected = name == "DnsServerCore.ApplicationCommon"
        ? common.GetProperty("sha256").GetString() : hashes.GetProperty(name).GetString();
    if (digest != expected)
        throw new InvalidDataException($"Reference assembly has the wrong digest: {name}");
    Emit(new { assembly = assembly.FullName, digest });
}

// S05-ADMISSION-001/002 with the S06 authority enabled. Use the same
// single worker and bounded marker queue as the original S05 capture.
if (Environment.ProcessorCount != 1)
    throw new InvalidOperationException("Set DOTNET_PROCESSOR_COUNT=1 for the admission trial");
Emit(new { runtime = Environment.Version.ToString(), process = Environment.ProcessId });

const int quietMs = 100;
const string apex = "lab.example.com";
const string local = "host." + apex;
const string warm = "warm.prime.example.com";
const string active = "active.prime.example.com";
const string other = "other.prime.example.com";
const BindingFlags flags = BindingFlags.Instance | BindingFlags.NonPublic;
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
var token = timeout.Token;
var endpoint = new IPEndPoint(IPAddress.Loopback, 54059);
using var peer = new UdpClient(new IPEndPoint(IPAddress.Loopback, 54060));
using var lead = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
lead.Connect(endpoint);
client.Connect(endpoint);

await using var log = new LogManager(true, args[0]);
await using var server = new DnsServer(args[0], args[0], endpoint, log, "ns." + apex);
server.Recursion = DnsServerRecursion.Allow;
server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
server.RandomizeName = false;
server.Forwarders = [new NameServerAddress(peer.Client.LocalEndPoint!)];
server.ForwarderRetries = 1;
server.ForwarderTimeout = 4000;
server.ClientTimeout = 2500;
server.MaxConcurrentResolutionsPerCore = 1;
server.UdpPayloadSize = 1232;
await server.StartAsync(true);
var zone = server.AuthZoneManager.CreatePrimaryZone(apex, false) ?? throw new InvalidDataException("Duplicate primary");
zone.Notify = AuthZoneNotify.None;
server.AuthZoneManager.SetRecord(apex, Address(local, 2));
var observer = new DispatchObserver();
typeof(DnsApplicationManager).GetField("_dnsRequestBlockingHandlers", flags)!
    .SetValue(server.DnsApplicationManager, new IDnsRequestBlockingHandler[] { observer });

var workers = typeof(DnsServer).GetField("_resolverTasks", flags)!.GetValue(server)!;
var count = workers.GetType().GetProperty("Count")!;
var queue = typeof(DnsServer).GetMethod("TryQueueResolverTask", flags)!;
var dispatch = typeof(DnsServer).GetMethod("ProcessRequestAsync", flags)!;
int queued = 0, completed = 0;
Func<object, Task> marker = _ =>
{
    Interlocked.Increment(ref completed);
    return Task.CompletedTask;
};
bool Enqueue() => (bool)queue.Invoke(server, [marker, null])!;
int Pending() => (int)count.GetValue(workers)!;

var steps = new ConcurrentDictionary<ushort, Step>();
var prime = UdpAsync(client, 45001, warm);
await AnswerAsync(await peer.ReceiveAsync(token), 45001);
await prime;
await DrainAsync();

var lookup = UdpAsync(lead, 45002, active);
var held = await peer.ReceiveAsync(token);
int running = Pending();
while (queued < 51 && Enqueue()) queued++;
if (running != 1 || queued != 50 || Volatile.Read(ref completed) != 0)
    throw new InvalidDataException($"Unexpected capacity {running}, queued {queued}, completed {completed}");

var join = TcpAsync(45003, active);
while (!observer.Events.Any(entry => entry.Id == 45003))
    await Task.Delay(1, token);
await UdpAsync(client, 45004, warm);
await UdpAsync(client, 45005, local);
await TcpAsync(45006, local);

// Confirm the full-queue decision separately from the absence of a UDP
// reply. Give the direct observation its own ID to avoid double-counting.
var control = Request(45009, other);
var outcome = await (Task<DnsDatagram>)dispatch.Invoke(server, [
    control, (IPEndPoint)client.Client.LocalEndPoint!, DnsTransportProtocol.Udp, true])!;
if (outcome is not null)
    throw new InvalidDataException("Unexpected saturated dispatch reply");
var drop = Start(45007, other, "udp", client.Client.LocalEndPoint!);
await client.SendAsync(Wire(drop.Request), token);
while (!observer.Events.Any(entry => entry.Id == 45007))
    await Task.Delay(1, token);
await QuietAsync();
// Count observed clients still awaiting this name, independently of the
// number of underlying resolver keys. No inference about private waiter lists.
var pendingIds = observer.Events.Where(e => e.Questions.Single().Name == active)
    .Select(e => e.Id).Order().ToArray();
if (!pendingIds.SequenceEqual(new ushort[] { 45002, 45003 }) || lookup.IsCompleted || join.IsCompleted
    || Pending() != 1 || Volatile.Read(ref completed) != 0 || Enqueue())
    throw new InvalidDataException("Admission changed while holding the upstream response");

await AnswerAsync(held, 45002);
await Task.WhenAll(lookup, join);
await DrainAsync();
var retry = UdpAsync(client, 45008, other);
await AnswerAsync(await peer.ReceiveAsync(token), 45008);
await retry;
await DrainAsync();
await QuietAsync();
int remaining = Pending();
if (server.DnsApplicationManager.DnsRequestBlockingHandlers.Single() != observer)
    throw new InvalidDataException("Missing recursive observer");
await server.StopAsync();
CheckQuiet();
CheckAssemblies();

var events = observer.Events.ToArray();
if (events.Length != 7)
    throw new InvalidDataException("Unexpected recursive dispatch count");
ushort[] Dispatches(DnsDatagram request, EndPoint source)
{
    var entries = events.Where(e => e.Id == request.Identifier).ToArray();
    if (entries.Length != (request.Question.Single().Name == local ? 0 : 1)
        || entries.Any(e => !e.Client.Equals(source) || !e.Questions.Single().Equals(request.Question.Single())))
        throw new InvalidDataException($"Uncorrelated recursive entry for {request.Identifier}");
    return entries.Select(e => e.Id).ToArray();
}
Emit(new {
    case_id = "S05-ADMISSION-001", queued, completed, running, remaining, quiet_ms = quietMs,
    pending_ids = pendingIds, dropped = outcome is null,
    dispatch_control = Dispatches(control, client.Client.LocalEndPoint!).Single(),
    steps = steps.OrderBy(pair => pair.Key).Select(pair => new {
        id = pair.Key, case_id = pair.Key is >= 45004 and <= 45006 ? "S05-ADMISSION-002" : "S05-ADMISSION-001",
        transport = pair.Value.Transport, query_hex = Hex(Wire(pair.Value.Request)),
        response_hex = pair.Value.Response, upstream = pair.Value.Upstream,
        dispatch_ids = Dispatches(pair.Value.Request, pair.Value.Source)
    })
});

async Task DrainAsync()
{
    while (Pending() != 0 || Volatile.Read(ref completed) != queued)
        await Task.Delay(1, token);
}

async Task QuietAsync()
{
    await Task.Delay(quietMs, token);
    CheckQuiet();
}

void CheckQuiet()
{
    token.ThrowIfCancellationRequested();
    if (peer.Available != 0 || client.Available != 0 || lead.Available != 0)
        throw new InvalidDataException("Unexpected traffic in quiet window");
}

static DnsDatagram Request(ushort id, string name) =>
    new(id, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
        [new DnsQuestionRecord(name, RecordType.A, DnsClass.IN)], udpPayloadSize: 1232);

Step Start(ushort id, string name, string transport, EndPoint source)
{
    var step = new Step(Request(id, name), transport, source);
    if (!steps.TryAdd(id, step))
        throw new InvalidDataException("Repeated admission client ID");
    return step;
}

static void Finish(Step step, byte[] packet)
{
    var response = Read(packet);
    if (!response.IsResponse || response.Identifier != step.Request.Identifier ||
        !response.Question.Single().Equals(step.Request.Question.Single()))
        throw new InvalidDataException("Uncorrelated admission reply");
    step.Response = Hex(packet);
}

async Task UdpAsync(UdpClient socket, ushort id, string name)
{
    var step = Start(id, name, "udp", socket.Client.LocalEndPoint!);
    await socket.SendAsync(Wire(step.Request), token);
    var packet = await socket.ReceiveAsync(token);
    if (!packet.RemoteEndPoint.Equals(endpoint))
        throw new InvalidDataException("Unexpected UDP source");
    Finish(step, packet.Buffer);
}

async Task TcpAsync(ushort id, string name)
{
    using var tcp = new TcpClient(AddressFamily.InterNetwork);
    await tcp.ConnectAsync(endpoint, token);
    var step = Start(id, name, "tcp", tcp.Client.LocalEndPoint!);
    var stream = tcp.GetStream();
    byte[] wire = Wire(step.Request);
    byte[] length = new byte[2];
    BinaryPrimitives.WriteUInt16BigEndian(length, checked((ushort)wire.Length));
    byte[] framed = [.. length, .. wire];
    await stream.WriteAsync(framed, token);
    await stream.ReadExactlyAsync(length, token);
    byte[] reply = new byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
    await stream.ReadExactlyAsync(reply, token);
    Finish(step, reply);
}

async Task AnswerAsync(UdpReceiveResult packet, ushort id)
{
    var step = steps[id];
    var dns = Read(packet.Buffer);
    var question = dns.Question.Single();
    if (!packet.RemoteEndPoint.Address.Equals(IPAddress.Loopback) || dns.IsResponse ||
        !dns.RecursionDesired || dns.CheckingDisabled || dns.DnssecOk || !question.Equals(step.Request.Question.Single()))
        throw new InvalidDataException("Unexpected admission upstream work");
    var reply = Wire(new DnsDatagram(dns.Identifier, true, DnsOpcode.StandardQuery,
        false, false, true, true, false, false, DnsResponseCode.NoError, dns.Question, [Address(question.Name, 9)]));
    await peer.SendAsync(reply, packet.RemoteEndPoint, token);
    step.Upstream.Add(new { peer = "default", query_hex = Hex(packet.Buffer), response_hex = Hex(reply) });
}

static string Hex(byte[] data) => Convert.ToHexStringLower(data);

static DnsResourceRecord Address(string name, int octet) =>
    new(name, RecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Parse($"192.0.2.{octet}")));

static byte[] Wire(DnsDatagram packet)
{
    using var stream = new MemoryStream();
    packet.WriteTo(stream);
    return stream.ToArray();
}

static DnsDatagram Read(byte[] data)
{
    using var stream = new MemoryStream(data);
    var packet = DnsDatagram.ReadFrom(stream);
    if (packet.ParsingException is not null || stream.Position != stream.Length)
        throw new InvalidDataException("Incomplete DNS packet");
    return packet;
}

static void Emit(object value) => Console.WriteLine(JsonSerializer.Serialize(value));

static void CheckAssemblies()
{
    if (AppDomain.CurrentDomain.GetAssemblies().Any(a => a.GetName().Name == "Microsoft.Bcl.Cryptography"))
        throw new InvalidOperationException("Excluded advisory dependency loaded");
}

// DnsServer.cs:4774 enters ProcessRecursiveQueryAsync by calling IsAllowedAsync.
// With blocking disabled, lines 4569–4609 invoke the hook even on cache hits.
// Returning false and then null keeps the unmodified server's normal resolution path.
sealed class DispatchObserver : IDnsRequestBlockingHandler
{
    public ConcurrentQueue<(ushort Id, IReadOnlyList<DnsQuestionRecord> Questions, IPEndPoint Client)> Events { get; } = new();

    public Task<bool> IsAllowedAsync(DnsDatagram request, IPEndPoint remoteEP)
    {
        // Validate after collection. The server catches exceptions raised by app handlers.
        Events.Enqueue((request.Identifier, request.Question, remoteEP));
        return Task.FromResult(false);
    }

    public Task<DnsDatagram?> ProcessRequestAsync(DnsDatagram request, IPEndPoint remoteEP)
        => Task.FromResult<DnsDatagram?>(null);
}

sealed record Step(DnsDatagram Request, string Transport, EndPoint Source)
{
    public string? Response { get; set; }
    public List<object> Upstream { get; } = new();
}
