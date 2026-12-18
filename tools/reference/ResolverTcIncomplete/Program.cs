// Development-only original-server capture of a correlated incomplete TC reply.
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
using Org.BouncyCastle.Crypto.Signers;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

if (args.Length != 5 || new FileInfo("/proc/self/ns/net").LinkTarget == args[0])
    throw new ArgumentException("Run through the isolated TC-incomplete capture harness");
CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from TC capture") : null;

using var manifest = JsonDocument.Parse(File.ReadAllText(args[1]));
using var commonReference = JsonDocument.Parse(File.ReadAllText(args[2]));
using var inputs = JsonDocument.Parse(File.ReadAllText(args[3]));
var spec = inputs.RootElement;
if (spec.GetProperty("case").GetString() != "S05-FORWARD-002" ||
    spec.GetProperty("scenario").GetString() != "correlated_incomplete_tc_udp")
    throw new InvalidDataException("Wrong TC-incomplete fixture");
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
var address = IPAddress.Parse(spec.GetProperty("address").GetString()!);
uint ttl = spec.GetProperty("ttl").GetUInt32();
ushort limit = spec.GetProperty("udp_limit").GetUInt16();
ushort firstId = spec.GetProperty("first_id").GetUInt16();
int quietMs = spec.GetProperty("quiet_ms").GetInt32();
var sources = spec.GetProperty("client_sources").EnumerateArray().Select(value => value.GetString()!).ToArray();
var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
var peerEndpoint = new IPEndPoint(IPAddress.Parse("127.0.0.11"), 53012);
using var udp = new UdpClient(peerEndpoint);
var tcp = new TcpListener(peerEndpoint);
tcp.Start();
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));

using (var controlUdp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
{
    byte[] marker = [0x73, 0x35, 0x74, 0x63];
    await controlUdp.SendAsync(marker, peerEndpoint, timeout.Token);
    var observed = await udp.ReceiveAsync(timeout.Token);
    if (!observed.Buffer.AsSpan().SequenceEqual(marker) ||
        !observed.RemoteEndPoint.Equals(controlUdp.Client.LocalEndPoint))
        throw new InvalidDataException("UDP observer control failed");
}
using (var controlTcp = new TcpClient(AddressFamily.InterNetwork))
{
    await controlTcp.ConnectAsync(peerEndpoint, timeout.Token);
    using var accepted = await tcp.AcceptTcpClientAsync(timeout.Token);
    if (!accepted.Client.RemoteEndPoint!.Equals(controlTcp.Client.LocalEndPoint))
        throw new InvalidDataException("TCP observer control failed");
}

await using var log = new LogManager(true, config);
await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
server.Recursion = DnsServerRecursion.Allow;
server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
server.EDnsClientSubnet = false;
server.ForwarderRetries = 1;
server.ForwarderTimeout = server.ClientTimeout = 2000;
server.UdpPayloadSize = limit;
server.Forwarders = [new NameServerAddress(peerEndpoint)];
await server.StartAsync(true);
Console.WriteLine(JsonSerializer.Serialize(new {
    process = Environment.ProcessId, runtime = Environment.Version.ToString(),
    culture = CultureInfo.CurrentCulture.Name, assemblies,
    path = "DnsServer UDP/Forwarder/TCP fallback/CacheZoneManager",
    case_id = spec.GetProperty("case").GetString(),
    scenario = spec.GetProperty("scenario").GetString(),
    peer_observer_udp = true, peer_observer_tcp = true,
    forwarder_peer = peerEndpoint.ToString(), observation_ms = quietMs,
}));

var clients = new List<object>();
var peers = new List<object>();
for (int index = 0; index < sources.Length; index++)
{
    using var client = new UdpClient(new IPEndPoint(IPAddress.Parse(sources[index]), 0));
    client.Connect(endpoint);
    ushort id = checked((ushort)(firstId + index));
    var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false,
        true, false, false, false, DnsResponseCode.NoError, [question], udpPayloadSize: limit);
    byte[] queryBytes = Wire(request);
    await client.SendAsync(queryBytes, timeout.Token);
    int before = peers.Count;
    if (index == 0)
    {
        var udpReceived = await udp.ReceiveAsync(timeout.Token);
        var udpQuery = Read(udpReceived.Buffer);
        if (udpQuery.IsResponse || udpQuery.Question.Count != 1 ||
            !udpQuery.Question.Single().Equals(question))
            throw new InvalidDataException("Unexpected TC UDP peer question");
        var incomplete = new DnsDatagram(udpQuery.Identifier, true, DnsOpcode.StandardQuery,
            false, true, udpQuery.RecursionDesired, true, false, false,
            DnsResponseCode.NoError, udpQuery.Question);
        byte[] incompleteWire = Wire(incomplete);
        BinaryPrimitives.WriteUInt16BigEndian(incompleteWire.AsSpan(6, 2), 1);
        var parsedIncomplete = Read(incompleteWire);
        if (!parsedIncomplete.Truncation || parsedIncomplete.ParsingException is null ||
            parsedIncomplete.Identifier != udpQuery.Identifier)
            throw new InvalidDataException("TC packet was not correlated and incomplete");
        await udp.SendAsync(incompleteWire, udpReceived.RemoteEndPoint, timeout.Token);
        peers.Add(new { transport = "udp", source = udpReceived.RemoteEndPoint.ToString(),
            query_hex = Convert.ToHexStringLower(udpReceived.Buffer),
            response_hex = Convert.ToHexStringLower(incompleteWire),
            parse_exception = parsedIncomplete.ParsingException.GetType().FullName });

        using var accepted = await tcp.AcceptTcpClientAsync(timeout.Token);
        using var stream = accepted.GetStream();
        byte[] prefix = new byte[2];
        await stream.ReadExactlyAsync(prefix, timeout.Token);
        int length = BinaryPrimitives.ReadUInt16BigEndian(prefix);
        if (length < 12 || length > 4096)
            throw new InvalidDataException("TC fallback TCP frame length invalid");
        byte[] tcpQueryBytes = new byte[length];
        await stream.ReadExactlyAsync(tcpQueryBytes, timeout.Token);
        var tcpQuery = Read(tcpQueryBytes);
        if (tcpQuery.IsResponse || tcpQuery.Question.Count != 1 ||
            !tcpQuery.Question.Single().Equals(question))
            throw new InvalidDataException("Unexpected TC TCP peer question");
        var full = new DnsDatagram(tcpQuery.Identifier, true, DnsOpcode.StandardQuery,
            false, false, tcpQuery.RecursionDesired, true, false, false,
            DnsResponseCode.NoError, tcpQuery.Question,
            [new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, ttl,
                new DnsARecordData(address))], udpPayloadSize: limit);
        byte[] fullWire = Wire(full);
        byte[] tcpLength = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(tcpLength, checked((ushort)fullWire.Length));
        await stream.WriteAsync(tcpLength, timeout.Token);
        await stream.WriteAsync(fullWire, timeout.Token);
        peers.Add(new { transport = "tcp", source = accepted.Client.RemoteEndPoint!.ToString(),
            query_hex = Convert.ToHexStringLower(tcpQueryBytes),
            response_hex = Convert.ToHexStringLower(fullWire) });
    }
    var clientReceived = await client.ReceiveAsync(timeout.Token);
    var clientReply = Read(clientReceived.Buffer);
    if (!clientReceived.RemoteEndPoint.Equals(endpoint) || !clientReply.IsResponse ||
        clientReply.Identifier != id || clientReply.Question.Count != 1 ||
        !clientReply.Question.Single().Equals(question))
        throw new InvalidDataException("Uncorrelated TC client reply");
    clients.Add(new { phase = index == 0 ? "cold" : "warm",
        source = client.Client.LocalEndPoint!.ToString(),
        query_hex = Convert.ToHexStringLower(queryBytes),
        response_hex = Convert.ToHexStringLower(clientReceived.Buffer),
        peer_requests = peers.Count - before });
}
await Task.Delay(quietMs, timeout.Token);
bool lateUdp = udp.Client.Available > 0;
bool lateTcp = tcp.Pending();
var listed = new List<DnsResourceRecord>();
server.CacheZoneManager.ListAllRecords(name, listed);
var cacheRecords = listed.Where(record =>
        record.Name.TrimEnd('.').Equals(name, StringComparison.OrdinalIgnoreCase))
    .Select(record => new { owner = record.Name, type = (int)record.Type,
        ttl = record.TTL, data = record.RDATA.ToString() }).ToArray();
await server.StopAsync();
tcp.Stop();
if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Excluded advisory dependency loaded");
Console.WriteLine(JsonSerializer.Serialize(new {
    @case = spec.GetProperty("case").GetString(), scenario = spec.GetProperty("scenario").GetString(),
    clients, peers, late_udp_peer_request = lateUdp, late_tcp_peer_request = lateTcp,
    cache_records = cacheRecords,
}));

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
        throw new InvalidDataException("Unconsumed TC probe packet bytes");
    return packet;
}
