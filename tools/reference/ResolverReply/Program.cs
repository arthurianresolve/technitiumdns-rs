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
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

bool stale = args.Length == 6 && args[5] == "--stale";
bool staleReferral = args.Length == 6 && args[5] == "--stale-referral";
bool staleZeroTtl = args.Length == 6 && args[5] == "--stale-zero-ttl";
bool failure = args.Length == 6 && args[5] == "--failure";
bool coldTimeout = args.Length == 6 && args[5] == "--timeout";
bool timeoutFallback = args.Length == 6 && args[5] == "--timeout-fallback";
bool timeoutFallbackConcurrent = args.Length == 6 && args[5] == "--timeout-fallback-concurrent";
bool staleSharing = args.Length == 6 && args[5] == "--stale-sharing";
bool staleSharingIneligible = args.Length == 6 && args[5] == "--stale-sharing-ineligible";
bool sharing = args.Length == 6 && args[5] == "--sharing";
bool sharingDot = args.Length == 6 && args[5] == "--sharing-dot";
bool sharingDoh2 = args.Length == 6 && args[5] == "--sharing-doh2";
bool allExpired = args.Length == 6 && args[5] == "--all-expired";
bool allExpiredRecovery = args.Length == 6 && args[5] == "--all-expired-recovery";
bool disconnect = args.Length == 6 && args[5] == "--disconnect";
bool sharedDisconnect = args.Length == 6 && args[5] == "--shared-disconnect";
bool sharedDisconnectDot = args.Length == 6 && args[5] == "--shared-disconnect-dot";
bool admission = args.Length == 6 && args[5] == "--admission";
bool ecs = args.Length == 6 && args[5] == "--ecs";
bool ecsWire = args.Length == 6 && args[5] == "--ecs-wire";
bool ecsZeroCoexistWire = args.Length == 6 && args[5] == "--ecs-zero-coexist-wire";
bool ecsChronological = args.Length == 6 && args[5] == "--ecs-chronological";
bool ecsExpiry = args.Length == 6 && args[5] == "--ecs-expiry";
bool ecsExpiryWire = args.Length == 6 && args[5] == "--ecs-expiry-wire";
bool ecsViews = args.Length == 6 && args[5] == "--ecs-views";
bool ecsSpecial = args.Length == 6 && args[5] == "--ecs-special";
bool ecsSpecialWire = args.Length == 6 && args[5] == "--ecs-special-wire";
bool ecsCapWire = args.Length == 6 && args[5] == "--ecs-cap-wire";
bool ecsOverlapLive = args.Length == 6 && args[5] == "--ecs-overlap-live";
bool ecsZeroDenial = args.Length == 6 && args[5] == "--ecs-zero-denial";
bool ecsOverlapConcurrent = args.Length == 6 && args[5] == "--ecs-overlap-concurrent";
bool ecsOverlapExpiry = args.Length == 6 && args[5] == "--ecs-overlap-expiry";
bool ecsOverlapNarrowExpiry = args.Length == 6 && args[5] == "--ecs-overlap-narrow-expiry";
bool ecsV6OverlapLive = args.Length == 6 && args[5] == "--ecs-v6-overlap-live";
bool ecsSpecialCoveringLive = args.Length == 6 && args[5] == "--ecs-special-covering-live";
bool ecsRefused = args.Length == 6 && args[5] == "--ecs-refused";
bool ecsUnsolicited = args.Length == 6 && args[5] == "--ecs-unsolicited";
bool ecsUnsolicitedTcp = args.Length == 6 && args[5] == "--ecs-unsolicited-tcp";
bool ecsCappedDoh = args.Length == 6 && args[5] == "--ecs-capped-doh2";
bool ecsCappedDot = args.Length == 6 && args[5] == "--ecs-capped-dot";
bool ecsUnsolicitedDot = args.Length == 6 && args[5] == "--ecs-unsolicited-dot";
bool ecsUnsolicitedDoh = args.Length == 6 && args[5] == "--ecs-unsolicited-doh2";
bool ecsUnsolicitedDoq = args.Length == 6 && args[5] == "--ecs-unsolicited-doq";
bool cacheAdmission = args.Length == 6 && args[5] == "--cache-admission";
bool cacheMaintenance = args.Length == 6 && args[5] == "--cache-maintenance";
if ((args.Length != 5 && !stale && !staleReferral && !staleZeroTtl && !failure && !coldTimeout && !timeoutFallback && !timeoutFallbackConcurrent && !staleSharing && !staleSharingIneligible && !sharing && !sharingDot && !sharingDoh2 && !allExpired && !allExpiredRecovery && !disconnect && !sharedDisconnect && !sharedDisconnectDot && !admission && !ecs && !ecsWire && !ecsZeroCoexistWire && !ecsChronological && !ecsExpiry && !ecsExpiryWire && !ecsViews && !ecsSpecial && !ecsSpecialWire && !ecsCapWire && !ecsOverlapLive && !ecsZeroDenial && !ecsOverlapConcurrent && !ecsOverlapExpiry && !ecsOverlapNarrowExpiry && !ecsV6OverlapLive && !ecsSpecialCoveringLive && !ecsRefused && !ecsUnsolicited && !ecsUnsolicitedTcp && !ecsCappedDot && !ecsCappedDoh && !ecsUnsolicitedDot && !ecsUnsolicitedDoh && !ecsUnsolicitedDoq && !cacheAdmission && !cacheMaintenance) || new FileInfo("/proc/self/ns/net").LinkTarget == args[0])
    throw new ArgumentException("Run via the isolated recursive reply harness");
CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from resolver reply capture")
    : null;

using var manifest = JsonDocument.Parse(File.ReadAllText(args[1]));
using var provenance = JsonDocument.Parse(File.ReadAllText(args[2]));
using var inputs = JsonDocument.Parse(File.ReadAllText(args[3]));
var spec = inputs.RootElement;
var hashes = manifest.RootElement.GetProperty("build_sha256");
var common = provenance.RootElement.GetProperty("provenance").GetProperty("assemblies").EnumerateArray()
    .Single(row => row.GetProperty("identity").GetString()!.StartsWith("DnsServerCore.ApplicationCommon, ", StringComparison.Ordinal));
var assemblies = new[] { typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly, Assembly.Load("DnsServerCore.ApplicationCommon") }
    .Select(assembly =>
    {
        string identity = assembly.GetName().Name!;
        string sha256 = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
        string? expected = identity == "DnsServerCore.ApplicationCommon"
            ? common.GetProperty("sha256").GetString() : hashes.GetProperty(identity).GetString();
        if (sha256 != expected)
            throw new InvalidDataException($"Reference assembly digest mismatch: {identity}");
        return new { identity = assembly.FullName, sha256 };
    }).ToArray();

if (stale || staleZeroTtl || failure)
{
    await ResolverStale.CaptureAsync(spec, args[4], assemblies, failure, staleZeroTtl);
    return;
}
if (staleReferral)
{
    await ResolverStaleReferral.CaptureAsync(spec, args[4], assemblies);
    return;
}
if (coldTimeout || timeoutFallback || timeoutFallbackConcurrent)
{
    await ResolverTimeout.CaptureAsync(spec, args[4], assemblies, timeoutFallback, timeoutFallbackConcurrent);
    return;
}
if (staleSharing || staleSharingIneligible)
{
    await ResolverStaleSharing.CaptureAsync(spec, args[4], assemblies, staleSharingIneligible);
    return;
}
if (sharing || sharingDot || sharingDoh2 || allExpired || allExpiredRecovery)
{
    await ResolverSharing.CaptureAsync(spec, args[4], assemblies, allExpired || allExpiredRecovery, allExpiredRecovery,
        sharingDoh2 ? "doh2" : sharingDot ? "dot" : "udp");
    return;
}
if (disconnect || sharedDisconnect || sharedDisconnectDot)
{
    await ResolverDisconnect.CaptureAsync(spec, args[4], assemblies, sharedDisconnect || sharedDisconnectDot, sharedDisconnectDot);
    return;
}
if (admission)
{
    await ResolverAdmission.CaptureAsync(spec, args[4], assemblies);
    return;
}
if (ecs || ecsWire || ecsZeroCoexistWire || ecsExpiry || ecsExpiryWire || ecsSpecial || ecsSpecialWire)
{
    await ResolverEcs.CaptureAsync(spec, args[4], assemblies,
        ecsWire || ecsZeroCoexistWire || ecsExpiryWire || ecsSpecialWire, ecsZeroCoexistWire);
    return;
}
if (ecsChronological)
{
    await ResolverEcsChronological.CaptureAsync(spec, args[4], assemblies);
    return;
}
if (ecsZeroDenial)
{
    await ResolverEcsZeroDenial.CaptureAsync(spec, args[4], assemblies);
    return;
}
if (ecsViews)
{
    await ResolverEcsViews.CaptureAsync(spec, args[4], assemblies);
    return;
}
if (ecsCapWire)
{
    await ResolverEcsCap.CaptureAsync(spec, args[4], assemblies);
    return;
}
if (ecsOverlapLive || ecsOverlapConcurrent || ecsOverlapExpiry || ecsOverlapNarrowExpiry || ecsV6OverlapLive || ecsSpecialCoveringLive)
{
    await ResolverEcsOverlapLive.CaptureAsync(spec, args[4], assemblies);
    return;
}
if (ecsRefused)
{
    await ResolverEcsRefused.CaptureAsync(spec, args[4], assemblies);
    return;
}
if (ecsUnsolicited)
{
    await ResolverEcsUnsolicited.CaptureAsync(spec, args[4], assemblies);
    return;
}
if (ecsUnsolicitedTcp)
{
    await ResolverEcsUnsolicitedTcp.CaptureAsync(spec, args[4], assemblies);
    return;
}
if (ecsUnsolicitedDot || ecsCappedDot)
{
    await ResolverEcsUnsolicitedTcp.CaptureAsync(spec, args[4], assemblies, tls: true, clientEcs: ecsCappedDot);
    return;
}
if (ecsUnsolicitedDoh || ecsCappedDoh)
{
    await ResolverEcsUnsolicitedDoh.CaptureAsync(spec, args[4], assemblies, clientEcs: ecsCappedDoh);
    return;
}
if (ecsUnsolicitedDoq)
{
    await ResolverEcsUnsolicitedQuic.CaptureAsync(spec, args[4], assemblies);
    return;
}
if (cacheAdmission || cacheMaintenance)
{
    await ResolverCacheAdmission.CaptureAsync(spec, args[4], assemblies, cacheMaintenance);
    return;
}

string name = spec.GetProperty("name").GetString()!;
var address = IPAddress.Parse(spec.GetProperty("address").GetString()!);
uint ttl = spec.GetProperty("ttl").GetUInt32();
ushort udpLimit = spec.GetProperty("udp_limit").GetUInt16();
ushort identifier = spec.GetProperty("first_id").GetUInt16();

using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
using var upstream = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
using var control = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
control.Connect((IPEndPoint)upstream.Client.LocalEndPoint!);
byte[] marker = [0x73, 0x35];
await control.SendAsync(marker, timeout.Token);
var received = await upstream.ReceiveAsync(timeout.Token);
if (!received.Buffer.AsSpan().SequenceEqual(marker) || !received.RemoteEndPoint.Equals(control.Client.LocalEndPoint))
    throw new InvalidDataException("Upstream observer control did not reach its socket");
var unexpected = upstream.ReceiveAsync(timeout.Token).AsTask();

var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
await using var log = new LogManager(true, args[4]);
await using var server = new DnsServer(args[4], args[4], endpoint, log, "fixture.example");
server.Recursion = DnsServerRecursion.Allow;
server.EnableBlocking = false;
server.EnableCachePrefetch = false;
server.ServeStale = false;
server.UdpPayloadSize = udpLimit;
server.Forwarders = [new NameServerAddress(upstream.Client.LocalEndPoint!)];
server.ForwarderRetries = 1;

// Supply the documented worker-result pair after admission and before the original reply formatter.
const BindingFlags privateInstance = BindingFlags.Instance | BindingFlags.NonPublic;
var serverType = typeof(DnsServer);
var pairType = serverType.GetNestedType("RecursiveResolveResponse", BindingFlags.NonPublic)!;
var completedTask = typeof(Task).GetMethod(nameof(Task.FromResult))!.MakeGenericMethod(pairType);
var tasks = serverType.GetField("_resolverTasks", privateInstance)!.GetValue(server)!;
var workerAt = tasks.GetType().GetProperty("Item")!;
var workerKey = serverType.GetMethod("GetResolverQueryKey", BindingFlags.Static | BindingFlags.NonPublic)!;
var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
string key = (string)workerKey.Invoke(null, [question, null])!;

using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
client.Connect(endpoint);
await server.StartAsync(true);
var rows = new List<object>();
foreach (var scenario in spec.GetProperty("scenarios").EnumerateArray())
{
    server.DnssecValidation = scenario.GetProperty("global_dnssec").GetBoolean();
    foreach (var query in spec.GetProperty("queries").EnumerateArray())
    {
        var standard = Fixture(scenario.GetProperty("checked"));
        var uncheckedReply = scenario.TryGetProperty("unchecked", out var bypass) ? Fixture(bypass) : standard;
        var pair = Activator.CreateInstance(pairType, standard, uncheckedReply)!;
        var result = completedTask.Invoke(null, [pair])!;
        workerAt.SetValue(tasks, result, [key]);
        var request = new DnsDatagram(identifier, false, DnsOpcode.StandardQuery, false, false, true, false,
            query.GetProperty("ad").GetBoolean(), query.GetProperty("cd").GetBoolean(), DnsResponseCode.NoError, [question],
            udpPayloadSize: query.GetProperty("edns").GetBoolean() ? udpLimit : (ushort)0,
            ednsFlags: query.GetProperty("do").GetBoolean() ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None);
        byte[] sent = Wire(request);
        await client.SendAsync(sent, timeout.Token);
        var response = await client.ReceiveAsync(timeout.Token);
        if (!response.RemoteEndPoint.Equals(endpoint) || !ReferenceEquals(result, workerAt.GetValue(tasks, [key])))
            throw new InvalidDataException($"Unknown reply source or missing resolver result for {identifier}");
        using var buffer = new MemoryStream(response.Buffer);
        var decoded = DnsDatagram.ReadFrom(buffer);
        if (buffer.Position != buffer.Length || decoded.Identifier != identifier || decoded.Question.Single().Name != name)
            throw new InvalidDataException($"Truncated or uncorrelated resolver reply for {identifier}");
        rows.Add(new {
            id = identifier++, scenario = scenario.GetProperty("name").GetString(), query = query.GetProperty("name").GetString(),
            query_hex = Convert.ToHexStringLower(sent), response_hex = Convert.ToHexStringLower(response.Buffer),
            rcode = (int)decoded.RCODE, ad = decoded.AuthenticData, cd = decoded.CheckingDisabled,
            udp_payload = decoded.EDNS?.UdpPayloadSize, dnssec_ok = decoded.DnssecOk,
            answers = decoded.Answer.Select(record => (int)record.Type).ToArray(),
            authority = decoded.Authority.Select(record => (int)record.Type).ToArray(),
            ede = decoded.EDNS?.Options.Select(option => option.Data).OfType<EDnsExtendedDnsErrorOptionData>()
                .Select(data => new { code = (int)data.InfoCode, text = data.ExtraText ?? "" }).ToArray() ?? [],
        });
    }
}
const int observationMs = 50;
if (await Task.WhenAny(unexpected, Task.Delay(observationMs, timeout.Token)) == unexpected)
{
    var packet = await unexpected;
    throw new InvalidDataException($"Injected replies unexpectedly emitted a peer request of {packet.Buffer.Length} bytes");
}
timeout.Token.ThrowIfCancellationRequested();
await server.StopAsync();
if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Excluded advisory dependency loaded");
Console.WriteLine(JsonSerializer.Serialize(new {
    process = Environment.ProcessId, runtime = Environment.Version.ToString(), culture = CultureInfo.CurrentCulture.Name,
    assemblies, observation_ms = observationMs, peer_observer_control = true, peer_queries = 0,
}));
foreach (var row in rows)
    Console.WriteLine(JsonSerializer.Serialize(row));

DnsDatagram Fixture(JsonElement state)
{
    DnssecStatus proof = Enum.Parse<DnssecStatus>(state.GetProperty("proof").GetString()!);
    var answer = new List<DnsResourceRecord>();
    var authority = new List<DnsResourceRecord>();
    var shape = state.GetProperty("shape").GetString();
    if (shape is "address" or "signed-address" or "mixed-chain" or "mixed-authority")
    {
        string owner = shape == "mixed-chain" ? $"target.{name}" : name;
        if (shape == "mixed-chain")
            answer.Add(new DnsResourceRecord(name, DnsResourceRecordType.CNAME, DnsClass.IN, ttl, new DnsCNAMERecordData(owner)));
        answer.Add(new DnsResourceRecord(owner, DnsResourceRecordType.A, DnsClass.IN, ttl, new DnsARecordData(address)));
        if (shape is "signed-address" or "mixed-authority")
            answer.Add(Signature(name, DnsResourceRecordType.A));
        if (shape == "mixed-authority")
            authority.Add(new DnsResourceRecord("example.com", DnsResourceRecordType.NS, DnsClass.IN, ttl,
                new DnsNSRecordData("ns.example.com")));
    }
    else if (shape == "signed-denial")
    {
        const string zone = "example.com";
        authority.Add(new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, ttl,
            new DnsSOARecordData($"ns.{zone}", $"hostmaster.{zone}", 1, 60, 60, 600, ttl)));
        authority.Add(Signature(zone, DnsResourceRecordType.SOA));
    }
    else if (shape != "empty")
    {
        throw new InvalidDataException($"Unknown resolver fixture shape: {shape}");
    }
    EDnsOption[]? options = state.TryGetProperty("ede", out var diagnostics)
        ? diagnostics.EnumerateArray().Select(ede => new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR,
            new EDnsExtendedDnsErrorOptionData((EDnsExtendedDnsErrorCode)ede.GetProperty("code").GetInt32(), ede.GetProperty("text").GetString()!))).ToArray()
        : null;
    var response = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, false, false,
        Enum.Parse<DnsResponseCode>(state.GetProperty("rcode").GetString()!), [question], answer, authority,
        udpPayloadSize: state.GetProperty("edns").GetBoolean() ? udpLimit : (ushort)0, options: options);
    response.SetDnssecStatusForAllRecords(proof);
    DnsResourceRecord? insecure = shape switch
    {
        "mixed-chain" => answer[1],
        "mixed-authority" => authority[0],
        _ => null,
    };
    if (insecure is not null)
        typeof(DnsResourceRecord).GetMethod("SetDnssecStatus", privateInstance)!.Invoke(insecure, [DnssecStatus.Insecure, true]);
    return response;
}

DnsResourceRecord Signature(string owner, DnsResourceRecordType covered) => new(owner, DnsResourceRecordType.RRSIG, DnsClass.IN, ttl,
    new DnsRRSIGRecordData(covered, DnssecAlgorithm.ED25519, checked((byte)owner.Split('.').Length), ttl,
        2000000000, 1700000000, 12345, "example.com", new byte[64]));

static byte[] Wire(DnsDatagram packet)
{
    using var output = new MemoryStream();
    packet.WriteTo(output);
    return output.ToArray();
}
