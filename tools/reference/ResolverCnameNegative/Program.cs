// Development-only pinned-original CNAME to terminal negative capture.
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

if (args.Length != 6 || new FileInfo("/proc/self/ns/net").LinkTarget == args[0])
    throw new ArgumentException("Run through the isolated CNAME-negative capture harness");
CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from CNAME-negative capture") : null;

using var manifest = JsonDocument.Parse(File.ReadAllText(args[1]));
using var commonReference = JsonDocument.Parse(File.ReadAllText(args[2]));
using var inputs = JsonDocument.Parse(File.ReadAllText(args[3]));
var spec = inputs.RootElement;
if (spec.GetProperty("case").GetString() != "S05-ECS-001")
    throw new InvalidDataException("CNAME-negative capture requires S05-ECS-001");
int modeIndex = int.Parse(args[4], CultureInfo.InvariantCulture);
string mode = spec.GetProperty("modes")[modeIndex].GetString()!;
string config = args[5];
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
string target = spec.GetProperty("target").GetString()!;
string zone = spec.GetProperty("zone").GetString()!;
uint ttl = spec.GetProperty("ttl").GetUInt32();
uint soaMinimum = spec.GetProperty("soa_minimum").GetUInt32();
ushort limit = spec.GetProperty("udp_limit").GetUInt16();
ushort firstId = spec.GetProperty("first_id").GetUInt16();
int quietMs = spec.GetProperty("quiet_ms").GetInt32();
byte aliasScope = spec.GetProperty("alias_scope").GetByte();
byte denialScope = spec.GetProperty("denial_scope").GetByte();
var clientEcs = spec.GetProperty("client_ecs");
var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
var peerEndpoint = new IPEndPoint(IPAddress.Parse("127.0.0.11"), 53011);
using var peer = new UdpClient(peerEndpoint);
using var control = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
control.Connect(peerEndpoint);

await using var log = new LogManager(true, config);
await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
server.Recursion = DnsServerRecursion.Allow;
server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
server.EDnsClientSubnet = true;
server.EDnsClientSubnetIPv4PrefixLength = clientEcs.GetProperty("source").GetByte();
server.ForwarderRetries = 1;
server.ForwarderTimeout = server.ClientTimeout = 1000;
server.UdpPayloadSize = limit;
server.Forwarders = [new NameServerAddress(peerEndpoint)];
await server.StartAsync(true);

byte[] marker = [0x73, 0x35, 0x63];
await control.SendAsync(marker, timeout.Token);
var observed = await peer.ReceiveAsync(timeout.Token);
if (!observed.Buffer.AsSpan().SequenceEqual(marker) ||
    !observed.RemoteEndPoint.Equals(control.Client.LocalEndPoint))
    throw new InvalidDataException("CNAME-negative peer observer control failed");
Console.WriteLine(JsonSerializer.Serialize(new {
    process = Environment.ProcessId, runtime = Environment.Version.ToString(),
    culture = CultureInfo.CurrentCulture.Name, assemblies,
    path = "DnsServer UDP/Forwarder/CacheZoneManager", case_id = spec.GetProperty("case").GetString(),
    scenario = spec.GetProperty("scenario").GetString(), mode,
    peer_observer_control = true, forwarder_peer = peerEndpoint.ToString(),
    ecs_enabled = server.EDnsClientSubnet, max_source = server.EDnsClientSubnetIPv4PrefixLength,
    observation_ms = quietMs,
}));

var pendingPeer = peer.ReceiveAsync(timeout.Token).AsTask();
var peerRows = new List<object>();
var clientRows = new List<object>();
var clientSources = spec.GetProperty("client_sources").EnumerateArray().Select(value => value.GetString()!).ToArray();
for (int index = 0; index < clientSources.Length; index++)
{
    using var client = new UdpClient(new IPEndPoint(IPAddress.Parse(clientSources[index]), 0));
    client.Connect(endpoint);
    ushort id = checked((ushort)(firstId + modeIndex * 10 + index));
    EDnsOption[] ecs = EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(
        clientEcs.GetProperty("source").GetByte(), 0,
        IPAddress.Parse(clientEcs.GetProperty("address").GetString()!));
    var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false,
        true, false, false, false, DnsResponseCode.NoError, [question],
        udpPayloadSize: limit, options: ecs);
    byte[] queryBytes = Wire(request);
    await client.SendAsync(queryBytes, timeout.Token);
    var clientTask = client.ReceiveAsync(timeout.Token).AsTask();
    int before = peerRows.Count;
    while (!clientTask.IsCompleted)
    {
        if (await Task.WhenAny(clientTask, pendingPeer) == clientTask)
            break;
        var forwarded = await pendingPeer;
        if (peerRows.Count >= 12)
            throw new InvalidDataException("CNAME-negative peer work exceeded bound");
        var peerQuery = Read(forwarded.Buffer);
        if (peerQuery.IsResponse || peerQuery.Question.Count != 1 ||
            peerQuery.Question.Single().Type != DnsResourceRecordType.A)
            throw new InvalidDataException("Unexpected CNAME-negative peer question");
        string queriedName = peerQuery.Question.Single().Name.TrimEnd('.');
        string kind = queriedName.Equals(name, StringComparison.OrdinalIgnoreCase) ? "alias" :
            queriedName.Equals(target, StringComparison.OrdinalIgnoreCase) ? "terminal" :
            throw new InvalidDataException("Unexpected CNAME-negative peer QNAME");
        var echoed = peerQuery.GetEDnsClientSubnetOption();
        EDnsOption[]? options = echoed is null ? null : EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(
            echoed.SourcePrefixLength, kind == "alias" ? aliasScope : denialScope, echoed.Address);
        DnsResourceRecord[] answers = kind == "alias"
            ? [new DnsResourceRecord(name, DnsResourceRecordType.CNAME, DnsClass.IN, ttl,
                new DnsCNAMERecordData(target))] : [];
        DnsResourceRecord[] authority = kind == "terminal"
            ? [new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, ttl,
                new DnsSOARecordData($"ns.{zone}", $"hostmaster.{zone}", 1, 60, 60, 600, soaMinimum))] : [];
        var rcode = kind == "terminal" && mode == "nxdomain"
            ? DnsResponseCode.NxDomain : DnsResponseCode.NoError;
        var reply = new DnsDatagram(peerQuery.Identifier, true, DnsOpcode.StandardQuery,
            false, false, peerQuery.RecursionDesired, true, false, false,
            rcode, peerQuery.Question, answers, authority, udpPayloadSize: limit,
            options: options);
        byte[] responseBytes = Wire(reply);
        await peer.SendAsync(responseBytes, forwarded.RemoteEndPoint, timeout.Token);
        peerRows.Add(new { phase = index == 0 ? "cold" : "warm", kind,
            source = forwarded.RemoteEndPoint.ToString(),
            query_hex = Convert.ToHexStringLower(forwarded.Buffer),
            response_hex = Convert.ToHexStringLower(responseBytes) });
        pendingPeer = peer.ReceiveAsync(timeout.Token).AsTask();
    }
    var received = await clientTask;
    var parsed = Read(received.Buffer);
    if (!received.RemoteEndPoint.Equals(endpoint) || !parsed.IsResponse ||
        parsed.Identifier != id || parsed.Question.Count != 1 ||
        !parsed.Question.Single().Equals(question))
        throw new InvalidDataException("Uncorrelated CNAME-negative client reply");
    clientRows.Add(new { phase = index == 0 ? "cold" : "warm",
        source = client.Client.LocalEndPoint!.ToString(),
        query_hex = Convert.ToHexStringLower(queryBytes),
        response_hex = Convert.ToHexStringLower(received.Buffer),
        peer_requests = peerRows.Count - before });
}

var quiet = Task.Delay(quietMs, timeout.Token);
bool latePeer = pendingPeer.IsCompleted || await Task.WhenAny(pendingPeer, quiet) != quiet;
var cache = new List<object>();
foreach (string owner in new[] { name, target })
{
    var listed = new List<DnsResourceRecord>();
    server.CacheZoneManager.ListAllRecords(owner, listed);
    cache.AddRange(listed.Where(record => record.Name.TrimEnd('.').Equals(owner, StringComparison.OrdinalIgnoreCase))
        .Select(record => {
            object? tag = record.Tag;
            PropertyInfo? ecsProperty = tag?.GetType().GetProperty("EDnsClientSubnet");
            return (object)new { owner = record.Name, type = (int)record.Type,
                ttl = record.TTL, data = record.RDATA.ToString(),
                tag_type = tag?.GetType().FullName,
                ecs_property_present = ecsProperty is not null,
                ecs = ecsProperty?.GetValue(tag)?.ToString() };
        }));
}
await server.StopAsync();
if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Excluded advisory dependency loaded");
Console.WriteLine(JsonSerializer.Serialize(new { @case = spec.GetProperty("case").GetString(),
    mode, clients = clientRows, peers = peerRows, late_peer_request = latePeer, cache_records = cache }));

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
        throw new InvalidDataException("Unconsumed CNAME-negative packet bytes");
    return packet;
}
