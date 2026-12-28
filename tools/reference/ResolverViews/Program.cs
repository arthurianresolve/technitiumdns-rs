using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text.Json;
using AdvancedForwarding;
using DnsServerCore;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using DnsServerCore.Dns.Applications;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

bool admission = args.Length == 8 && args[7] == "--admission";
bool ecsJoint = args.Length == 8 && args[7] == "--ecs-joint";
bool multiTarget = args.Length == 8 && args[7] == "--multi-target";
bool multiEcsUnsolicited = args.Length == 8 && args[7] == "--multi-ecs-unsolicited";
bool multiEcsMixedIo = args.Length == 8 && args[7] == "--multi-ecs-mixed-io";
bool multiCap = args.Length == 8 && args[7] == "--multi-cap";
bool multiStale = args.Length == 8 && args[7] == "--multi-stale";
bool multiStaleFailure = args.Length == 8 && args[7] == "--multi-stale-failure";
bool multiStaleNegative = args.Length == 8 && args[7] == "--multi-stale-negative";
bool multiStaleViews = args.Length == 8 && args[7] == "--multi-stale-views";
bool multiStaleDisconnect = args.Length == 8 && args[7] == "--multi-stale-disconnect";
bool multiStaleJoinedDisconnect = args.Length == 8 && args[7] == "--multi-stale-joined-disconnect";
bool forwarderTrial = args.Length == 8 && args[7] == "--forwarder-trial";
bool multiSharing = args.Length == 8 && args[7] == "--multi-target-sharing";
bool multiEdnsSharing = args.Length == 8 && args[7] == "--multi-target-edns-sharing";
bool multiOptionSharing = args.Length == 8 && args[7] == "--multi-target-option-sharing";
bool dohForwarding = args.Length == 8 && args[7] == "--doh-forwarding";
bool doqViews = args.Length == 8 && args[7] == "--doq-views";
bool dotForwarding = args.Length == 8 && args[7] == "--dot-forwarding";
if ((args.Length != 7 && !forwarderTrial && !admission && !ecsJoint && !multiTarget && !multiEcsUnsolicited && !multiEcsMixedIo && !multiCap && !multiStale && !multiStaleFailure && !multiStaleNegative && !multiStaleViews && !multiStaleDisconnect && !multiStaleJoinedDisconnect && !multiSharing && !multiEdnsSharing && !multiOptionSharing && !dohForwarding && !dotForwarding && !doqViews) || new FileInfo("/proc/self/ns/net").LinkTarget == args[0])
    throw new ArgumentException("Run through the isolated resolver view capture script");
CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from resolver view capture") : null;

using var manifest = JsonDocument.Parse(File.ReadAllText(args[1]));
using var commonReference = JsonDocument.Parse(File.ReadAllText(args[2]));
using var inputs = JsonDocument.Parse(File.ReadAllText(args[3]));
var spec = inputs.RootElement;
var pins = manifest.RootElement.GetProperty("build_sha256");
var common = commonReference.RootElement.GetProperty("provenance").GetProperty("assemblies").EnumerateArray()
    .Single(row => row.GetProperty("identity").GetString()!.StartsWith("DnsServerCore.ApplicationCommon, ", StringComparison.Ordinal));
var assemblies = new[] { typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly,
    typeof(IDnsServer).Assembly, typeof(App).Assembly }.Select(assembly =>
{
    string name = assembly.GetName().Name!;
    string sha256 = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
    string? expected = name switch {
        "DnsServerCore.ApplicationCommon" => common.GetProperty("sha256").GetString(),
        "AdvancedForwardingApp" => args[5],
        _ => pins.GetProperty(name).GetString(),
    };
    if (sha256 != expected)
        throw new InvalidDataException($"Resolver view assembly digest mismatch: {name}");
    return new { identity = assembly.FullName, sha256 };
}).ToArray();

if (doqViews)
{
    using var forwardingApp = new App();
    var observer = new RouteObserver(forwardingApp);
    await ResolverEcsUnsolicitedQuic.CaptureAsync(spec, args[6], assemblies, async server =>
    {
        var internalServerType = typeof(DnsServer).Assembly.GetType("DnsServerCore.Dns.Applications.InternalDnsServer", true)!;
        var internalServer = (IDnsServer)Activator.CreateInstance(internalServerType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public, null,
            [server, "doq-view-capture", args[6]], CultureInfo.InvariantCulture)!;
        await forwardingApp.InitializeAsync(internalServer, spec.GetProperty("forwarding").GetRawText());
        typeof(DnsApplicationManager).GetField("_dnsAuthoritativeRequestHandlers",
            BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(server.DnsApplicationManager, new IDnsAuthoritativeRequestHandler[] { observer });
    });
    Console.WriteLine(JsonSerializer.Serialize(new { routes = observer.Traces.ToArray() }));
    return;
}

if (forwarderTrial)
{
    await ForwarderTrial.RunAsync(spec, args[6], assemblies);
    return;
}
if (admission)
{
    await ResolverViewAdmission.CaptureAsync(spec, args[6], assemblies);
    return;
}
if (ecsJoint)
{
    await ResolverEcsJoint.CaptureAsync(spec, int.Parse(args[4], CultureInfo.InvariantCulture), args[6], assemblies);
    return;
}
if (multiTarget)
{
    await ResolverMultiTarget.CaptureAsync(spec, int.Parse(args[4], CultureInfo.InvariantCulture), args[6], assemblies);
    return;
}
if (multiEcsUnsolicited)
{
    await ResolverMultiEcsUnsolicited.CaptureAsync(spec, args[6], assemblies);
    return;
}
if (multiEcsMixedIo)
{
    await ResolverMultiEcsMixedIo.CaptureAsync(spec, args[6], assemblies);
    return;
}
if (multiCap)
{
    await ResolverMultiCap.CaptureAsync(spec, int.Parse(args[4], CultureInfo.InvariantCulture), args[6], assemblies);
    return;
}
if (multiStale || multiStaleFailure || multiStaleNegative)
{
    await ResolverMultiStale.CaptureAsync(spec, int.Parse(args[4], CultureInfo.InvariantCulture), args[6], assemblies);
    return;
}
if (multiStaleViews)
{
    await ResolverMultiStaleViews.CaptureAsync(spec, int.Parse(args[4], CultureInfo.InvariantCulture), args[6], assemblies);
    return;
}
if (multiStaleDisconnect || multiStaleJoinedDisconnect)
{
    await ResolverMultiStaleDisconnect.CaptureAsync(spec, args[6], assemblies, multiStaleJoinedDisconnect);
    return;
}
if (multiSharing || multiEdnsSharing || multiOptionSharing)
{
    await ResolverMultiTargetSharing.CaptureAsync(spec, int.Parse(args[4], CultureInfo.InvariantCulture), args[6], assemblies);
    return;
}
if (dohForwarding)
{
    await ResolverDohForwarding.CaptureAsync(spec, int.Parse(args[4], CultureInfo.InvariantCulture), args[6], assemblies);
    return;
}
if (dotForwarding)
{
    await ResolverDotForwarding.CaptureAsync(spec, int.Parse(args[4], CultureInfo.InvariantCulture), args[6], assemblies);
    return;
}

var trial = spec.GetProperty("trials")[int.Parse(args[4], CultureInfo.InvariantCulture)];

string name = spec.GetProperty("name").GetString()!;
uint ttl = spec.GetProperty("ttl").GetUInt32();
int quietMs = spec.GetProperty("quiet_ms").GetInt32();
int warmSettleMs = spec.GetProperty("warm_settle_ms").GetInt32();
ushort firstId = spec.GetProperty("first_id").GetUInt16();
var serverEndpoint = IPEndPoint.Parse(spec.GetProperty("server").GetString()!);
var clientAddresses = spec.GetProperty("clients").EnumerateArray().Select(value => IPAddress.Parse(value.GetString()!)).ToArray();
var peerEndpoints = spec.GetProperty("peers").EnumerateArray().Select(value => IPEndPoint.Parse(value.GetString()!)).ToArray();
var addresses = trial.GetProperty("addresses").EnumerateArray().Select(value => IPAddress.Parse(value.GetString()!)).ToArray();
int[] order = trial.GetProperty("order").EnumerateArray().Select(value => value.GetInt32()).ToArray();
if (clientAddresses.Length != 2 || peerEndpoints.Length != 2 || addresses.Length != 2 ||
    order.Length != 2 || order.Distinct().Count() != 2 || order.Any(value => value is < 0 or > 1))
    throw new InvalidDataException("Resolver view fixture needs two distinct views");

using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
using var peer0 = new UdpClient(peerEndpoints[0]);
using var peer1 = new UdpClient(peerEndpoints[1]);
using var client0 = new UdpClient(new IPEndPoint(clientAddresses[0], 0));
using var client1 = new UdpClient(new IPEndPoint(clientAddresses[1], 0));
UdpClient[] peers = [peer0, peer1];
UdpClient[] clients = [client0, client1];
foreach (var client in clients)
    client.Connect(serverEndpoint);

await using var log = new LogManager(true, args[6]);
await using var server = new DnsServer(args[6], args[6], serverEndpoint, log, "fixture.example");
server.Recursion = DnsServerRecursion.Allow;
server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
server.ForwarderRetries = 1;
server.ForwarderTimeout = 1000;
server.ClientTimeout = 4000;
server.UdpPayloadSize = spec.GetProperty("udp_limit").GetUInt16();
await server.StartAsync(true);

var internalServerType = typeof(DnsServer).Assembly.GetType("DnsServerCore.Dns.Applications.InternalDnsServer", true)!;
var internalServer = (IDnsServer)Activator.CreateInstance(internalServerType,
    BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public, null,
    [server, "view-capture", args[6]], CultureInfo.InvariantCulture)!;
using var app = new App();
string appConfig = JsonSerializer.Serialize(new {
    networkGroupMap = new Dictionary<string, string> {
        [$"{clientAddresses[0]}/32"] = "first", [$"{clientAddresses[1]}/32"] = "second",
    },
    forwarders = peerEndpoints.Select((peer, index) => new {
        name = $"peer{index}", forwarderProtocol = "Udp",
        forwarderAddresses = new[] { peer.ToString() }, dnssecValidation = false,
    }).ToArray(),
    groups = new[] { 0, 1 }.Select(index => new {
        name = index == 0 ? "first" : "second",
        forwardings = new[] { new { domains = new[] { name }, forwarders = new[] { $"peer{index}" } } },
    }).ToArray(),
});
await app.InitializeAsync(internalServer, appConfig);
var routeObserver = new RouteObserver(app);
typeof(DnsApplicationManager).GetField("_dnsAuthoritativeRequestHandlers", BindingFlags.Instance | BindingFlags.NonPublic)!
    .SetValue(server.DnsApplicationManager, new IDnsAuthoritativeRequestHandler[] { routeObserver });
if (server.DnsApplicationManager.DnsAuthoritativeRequestHandlers.Count != 1)
    throw new InvalidDataException("Original server did not register the forwarding observer");

var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
var requests = Enumerable.Range(0, 2).Select(index => new DnsDatagram((ushort)(firstId + index), false,
    DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
    [question])).ToArray();
Task<UdpReceiveResult>[] clientReplies = clients.Select(client => client.ReceiveAsync(timeout.Token).AsTask()).ToArray();
Task<UdpReceiveResult>[] peerRequests = peers.Select(peer => peer.ReceiveAsync(timeout.Token).AsTask()).ToArray();
await clients[order[0]].SendAsync(Wire(requests[order[0]]), timeout.Token);
await peerRequests[order[0]];
if (clientReplies[order[0]].IsCompleted || peerRequests[order[1]].IsCompleted)
    throw new InvalidDataException("First view was not held before the second entered lookup");
await clients[order[1]].SendAsync(Wire(requests[order[1]]), timeout.Token);
await Task.WhenAll(peerRequests);
if (clientReplies.Any(reply => reply.IsCompleted) || routeObserver.Traces.Count != 2)
    throw new InvalidDataException("Two view misses did not overlap while both peers held replies");
var upstream = new object[2];
for (int index = 0; index < 2; index++)
{
    var packet = peerRequests[index].Result;
    var query = Read(packet.Buffer);
    if (query.IsResponse || !query.RecursionDesired || !query.Question.Single().Equals(question))
        throw new InvalidDataException("Unexpected resolver view peer question");
    await AnswerPeer(index, packet);
    upstream[index] = new {
        peer = peerEndpoints[index].ToString(), source = packet.RemoteEndPoint.Address.ToString(),
        question = query.Question.Single().Name, type = (int)query.Question.Single().Type,
        rd = query.RecursionDesired, public_ecs = query.GetEDnsClientSubnetOption(noShadow: true) is not null,
        query_hex = Convert.ToHexStringLower(packet.Buffer),
    };
}
await Task.WhenAll(clientReplies);
var cold = Enumerable.Range(0, 2).Select(index => Observe(clientReplies[index].Result, index, "cold")).ToArray();
await Task.Delay(warmSettleMs, timeout.Token);
var cacheAfterCold = Enumerable.Range(0, 2).Select(CachedAddress).ToArray();
var warm = new object[2];
var warmUpstream = new List<object>();
Task<UdpReceiveResult>[] pending = peers.Select(peer => peer.ReceiveAsync(timeout.Token).AsTask()).ToArray();
for (int index = 0; index < 2; index++)
{
    await clients[index].SendAsync(Wire(requests[index]), timeout.Token);
    var replyTask = clients[index].ReceiveAsync(timeout.Token).AsTask();
    while (!replyTask.IsCompleted)
    {
        var observed = Task.WhenAny(pending);
        if (await Task.WhenAny(replyTask, observed) == replyTask)
            break;
        var finished = await observed;
        var packet = await finished;
        int peerIndex = Array.IndexOf(pending, finished);
        if (peerIndex < 0)
            throw new InvalidDataException("Warm peer observation lost its destination");
        await AnswerPeer(peerIndex, packet);
        warmUpstream.Add(new { peer = peerEndpoints[peerIndex].ToString(),
            source = packet.RemoteEndPoint.Address.ToString(), query_hex = Convert.ToHexStringLower(packet.Buffer) });
        pending[peerIndex] = peers[peerIndex].ReceiveAsync(timeout.Token).AsTask();
    }
    warm[index] = Observe(await replyTask, index, "warm");
}
var peerArrived = Task.WhenAny(pending);
var quietElapsed = Task.Delay(quietMs, timeout.Token);
if (pending.Any(task => task.IsCompleted) || await Task.WhenAny(peerArrived, quietElapsed) != quietElapsed)
    throw new InvalidDataException("Unexpected peer request during the quiet observation window");
timeout.Token.ThrowIfCancellationRequested();
var cacheAfterWarm = Enumerable.Range(0, 2).Select(CachedAddress).ToArray();
await server.StopAsync();
if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Excluded advisory dependency loaded");
Console.WriteLine(JsonSerializer.Serialize(new {
    process = Environment.ProcessId, runtime = Environment.Version.ToString(), culture = CultureInfo.CurrentCulture.Name,
    assemblies, scenario = trial.GetProperty("scenario").GetString(), case_id = trial.GetProperty("case").GetString(),
    first_held_view = order[0], warm_settle_ms = warmSettleMs, quiet_ms = quietMs, overlap = true,
}));
Console.WriteLine(JsonSerializer.Serialize(new { routes = routeObserver.Traces.ToArray(), upstream, cold, warm,
    cache_after_cold = cacheAfterCold, cache_after_warm = cacheAfterWarm,
    warm_upstream = warmUpstream, warm_peer_requests = warmUpstream.Count }));

string? CachedAddress(int view)
{
    if (!routeObserver.Requests.TryGetValue(clientAddresses[view].ToString(), out var request))
        throw new InvalidDataException($"Missing resolver view request for {view}");
    return server.CacheZoneManager.Query(request, false)?.Answer
        .Select(record => (record.RDATA as DnsARecordData)?.Address.ToString())
        .FirstOrDefault(address => address is not null);
}

object Observe(UdpReceiveResult packet, int view, string phase)
{
    var response = Read(packet.Buffer);
    var answer = response.Answer.SingleOrDefault(record => record.Type == DnsResourceRecordType.A);
    if (phase == "cold" && answer is null)
        throw new InvalidDataException($"Cold view {view} had no A answer");
    if (!packet.RemoteEndPoint.Equals(serverEndpoint) || response.Identifier != firstId + view ||
        response.Question.Count != 1 || !response.Question.Single().Equals(question))
        throw new InvalidDataException($"Uncorrelated {phase} response for view {view}: " +
            $"peer={packet.RemoteEndPoint}, id={response.Identifier}, questions={response.Question.Count}, " +
            $"answers={response.Answer.Count}, rcode={response.RCODE}, hex={Convert.ToHexStringLower(packet.Buffer)}");
    return new {
        view, phase, id = response.Identifier, rcode = (int)response.RCODE,
        address = (answer?.RDATA as DnsARecordData)?.Address.ToString(), ttl = answer?.TTL,
        ad = response.AuthenticData, cd = response.CheckingDisabled,
        public_ecs = response.GetEDnsClientSubnetOption(noShadow: true) is not null,
        response_hex = Convert.ToHexStringLower(packet.Buffer),
    };
}

async Task AnswerPeer(int index, UdpReceiveResult packet)
{
    var query = Read(packet.Buffer);
    if (query.IsResponse || !query.RecursionDesired || !query.Question.Single().Equals(question))
        throw new InvalidDataException("Unexpected resolver view peer question");
    var response = new DnsDatagram(query.Identifier, true, DnsOpcode.StandardQuery, false, false, true, true,
        false, false, DnsResponseCode.NoError, query.Question,
        [new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, ttl, new DnsARecordData(addresses[index]))]);
    await peers[index].SendAsync(Wire(response), packet.RemoteEndPoint, timeout.Token);
}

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
    if (stream.Position != stream.Length)
        throw new InvalidDataException("Unconsumed resolver view DNS packet bytes");
    return packet;
}

public sealed class RouteObserver(App app) : IDnsAuthoritativeRequestHandler
{
    public ConcurrentQueue<object> Traces { get; } = new();
    public ConcurrentDictionary<string, DnsDatagram> Requests { get; } = new();

    public async Task<DnsDatagram?> ProcessRequestAsync(DnsDatagram request, IPEndPoint remoteEP,
        DnsTransportProtocol protocol, bool isRecursionAllowed)
    {
        var result = await app.ProcessRequestAsync(request, remoteEP, protocol, isRecursionAllowed);
        Requests[remoteEP.Address.ToString()] = request;
        var shadow = request.GetEDnsClientSubnetOption();
        var selected = result?.Authority.Select(record => {
            var target = (DnsForwarderRecordData)record.RDATA;
            return new { protocol = target.Protocol.ToString(), endpoint = target.Forwarder,
                validation = target.DnssecValidation };
        }).ToArray();
        Traces.Enqueue(new { client = remoteEP.Address.ToString(),
            shadow = shadow is null ? null : $"{shadow.Address}/{shadow.SourcePrefixLength}",
            public_ecs = request.GetEDnsClientSubnetOption(noShadow: true) is not null,
            routes = selected });
        return result;
    }
}
