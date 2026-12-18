// Development-only oversized two-forwarder EDE observation on pinned original code.
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AdvancedForwarding;
using DnsServerCore;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using DnsServerCore.Dns.Applications;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

if (args.Length != 6 || new FileInfo("/proc/self/ns/net").LinkTarget == args[0])
    throw new ArgumentException("Run through the isolated multi-EDE harness");
CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from multi-EDE capture") : null;

using var manifest = JsonDocument.Parse(File.ReadAllText(args[1]));
using var commonReference = JsonDocument.Parse(File.ReadAllText(args[2]));
using var forwardingReference = JsonDocument.Parse(File.ReadAllText(args[3]));
using var inputs = JsonDocument.Parse(File.ReadAllText(args[4]));
var spec = inputs.RootElement;
if (spec.GetProperty("case").GetString() != "S05-MULTI-EDE-BOUND")
    throw new InvalidDataException("Wrong multi-EDE fixture");
var pins = manifest.RootElement.GetProperty("build_sha256");
var common = commonReference.RootElement.GetProperty("provenance").GetProperty("assemblies")
    .EnumerateArray().Single(row => row.GetProperty("identity").GetString()!
        .StartsWith("DnsServerCore.ApplicationCommon, ", StringComparison.Ordinal));
var appReference = forwardingReference.RootElement.GetProperty("provenance").GetProperty("assemblies")
    .EnumerateArray().Single(row => row.GetProperty("identity").GetString()!
        .StartsWith("AdvancedForwardingApp, ", StringComparison.Ordinal));
Assembly[] loaded = [typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly,
    Assembly.Load("DnsServerCore.ApplicationCommon"), typeof(App).Assembly];
var assemblies = loaded.Select(assembly =>
{
    string name = assembly.GetName().Name!;
    string digest = Sha(File.ReadAllBytes(assembly.Location));
    string? expected = name switch {
        "DnsServerCore.ApplicationCommon" => common.GetProperty("sha256").GetString(),
        "AdvancedForwardingApp" => appReference.GetProperty("sha256").GetString(),
        _ => pins.GetProperty(name).GetString(),
    };
    if (digest != expected)
        throw new InvalidDataException($"Reference assembly digest mismatch: {name}");
    return new { identity = assembly.FullName, sha256 = digest };
}).ToArray();

IPEndPoint serverEndpoint = IPEndPoint.Parse(spec.GetProperty("server").GetString()!);
IPAddress clientAddress = IPAddress.Parse(spec.GetProperty("client_source").GetString()!);
IPEndPoint[] peers = spec.GetProperty("peers").EnumerateArray()
    .Select(row => IPEndPoint.Parse(row.GetString()!)).ToArray();
int[] edeCodes = spec.GetProperty("ede_codes").EnumerateArray().Select(row => row.GetInt32()).ToArray();
string name = spec.GetProperty("name").GetString()!;
ushort queryId = spec.GetProperty("query_id").GetUInt16();
ushort udpLimit = spec.GetProperty("udp_limit").GetUInt16();
int textBytes = spec.GetProperty("ede_text_bytes").GetInt32();
int holdMs = spec.GetProperty("first_reply_hold_ms").GetInt32();
int observationMs = spec.GetProperty("observation_ms").GetInt32();
if (peers.Length != 2 || edeCodes.Length != 2 || peers[0].Equals(peers[1]) ||
    textBytes is < 32768 or > 50000 || holdMs is < 0 or > 200 ||
    observationMs is < 0 or > 500)
    throw new InvalidDataException("Unbounded or invalid multi-EDE fixture");

using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(15));
var listeners = peers.Select(peer => new TcpListener(peer)).ToArray();
foreach (var listener in listeners)
    listener.Start();
try
{
    await using var log = new LogManager(true, args[5]);
    await using var server = new DnsServer(args[5], args[5], serverEndpoint, log, "fixture.example");
    server.Recursion = DnsServerRecursion.Allow;
    server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
    server.ForwarderRetries = 1;
    server.ForwarderTimeout = spec.GetProperty("forwarder_timeout_ms").GetInt32();
    server.ClientTimeout = spec.GetProperty("client_timeout_ms").GetInt32();
    server.UdpPayloadSize = udpLimit;
    await server.StartAsync(true);

    Type internalType = typeof(DnsServer).Assembly.GetType(
        "DnsServerCore.Dns.Applications.InternalDnsServer", true)!;
    var internalServer = (IDnsServer)Activator.CreateInstance(internalType,
        BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public,
        null, [server, "multi-ede-bound", args[5]], CultureInfo.InvariantCulture)!;
    using var app = new App();
    string appConfig = JsonSerializer.Serialize(new {
        networkGroupMap = new Dictionary<string, string> { [$"{clientAddress}/32"] = "one" },
        forwarders = new[] { new {
            name = "both", forwarderProtocol = "Tcp",
            forwarderAddresses = peers.Select(peer => peer.ToString()).ToArray(),
            dnssecValidation = false,
        } },
        groups = new[] { new {
            name = "one",
            forwardings = new[] { new { domains = new[] { name }, forwarders = new[] { "both" } } },
        } },
    });
    await app.InitializeAsync(internalServer, appConfig);
    var routeObserver = new RouteProbe(app);
    typeof(DnsApplicationManager).GetField("_dnsAuthoritativeRequestHandlers",
        BindingFlags.Instance | BindingFlags.NonPublic)!
        .SetValue(server.DnsApplicationManager, new IDnsAuthoritativeRequestHandler[] { routeObserver });
    if (server.DnsApplicationManager.DnsAuthoritativeRequestHandlers.Count != 1)
        throw new InvalidDataException("Original server did not register the route observer");

    Console.WriteLine(JsonSerializer.Serialize(new {
        process = Environment.ProcessId, runtime = Environment.Version.ToString(),
        culture = CultureInfo.CurrentCulture.Name, assemblies,
        netns = new FileInfo("/proc/self/ns/net").LinkTarget,
        parent_netns = args[0], case_id = spec.GetProperty("case").GetString(),
        path = spec.GetProperty("path").GetString(),
    }));

    var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
    var request = new DnsDatagram(queryId, false, DnsOpcode.StandardQuery,
        false, false, true, false, false, false, DnsResponseCode.NoError,
        [question], udpPayloadSize: udpLimit);
    using var client = new TcpClient(new IPEndPoint(clientAddress, 0));
    await client.ConnectAsync(serverEndpoint, budget.Token);
    NetworkStream clientStream = client.GetStream();
    byte[] clientQuery = Wire(request);
    await WriteFrame(clientStream, clientQuery, budget.Token);
    using var clientBudget = new CancellationTokenSource(TimeSpan.FromMilliseconds(
        spec.GetProperty("client_timeout_ms").GetInt32() + 2000));
    Task<ClientObservation> clientResult = ReadClient(clientStream, clientBudget.Token);

    Task<TcpClient>[] accepts = listeners.Select(listener =>
        listener.AcceptTcpClientAsync(budget.Token).AsTask()).ToArray();
    await Task.WhenAll(accepts);
    using var peer0 = accepts[0].Result;
    using var peer1 = accepts[1].Result;
    TcpClient[] connections = [peer0, peer1];
    var peerQueries = new List<object>();
    var peerReplies = new List<object>();
    byte[][] queryWires = new byte[2][];
    for (int i = 0; i < 2; i++)
    {
        byte[] wire = await ReadFrame(connections[i].GetStream(), budget.Token)
            ?? throw new EndOfStreamException($"Peer {i} closed before query");
        DnsDatagram query = Read(wire);
        if (query.IsResponse || query.Question.Count != 1 || !query.Question.Single().Equals(question))
            throw new InvalidDataException($"Wrong multi-EDE peer question {i}");
        queryWires[i] = wire;
        peerQueries.Add(new { peer = peers[i].ToString(), source = connections[i].Client.RemoteEndPoint?.ToString(),
            query_id = query.Identifier, query_hex = Hex(wire) });
    }
    string[] routes = routeObserver.Routes.Single();
    if (routes.Length != 2 || !routes.All(route => route.StartsWith("Tcp:", StringComparison.Ordinal)))
        throw new InvalidDataException("Original route did not select both TCP forwarders");

    for (int i = 0; i < 2; i++)
    {
        DnsDatagram query = Read(queryWires[i]);
        string prefix = $"peer-{i}:";
        string text = prefix + new string(i == 0 ? 'A' : 'B', textBytes - prefix.Length);
        var response = new DnsDatagram(query.Identifier, true, DnsOpcode.StandardQuery,
            false, false, query.RecursionDesired, true, false, false,
            DnsResponseCode.ServerFailure, query.Question, [], [],
            udpPayloadSize: udpLimit,
            options: [new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR,
                new EDnsExtendedDnsErrorOptionData((EDnsExtendedDnsErrorCode)edeCodes[i], text))]);
        byte[] wire = Wire(response);
        if (wire.Length > ushort.MaxValue ||
            Read(wire).EDNS?.Options.Select(option => option.Data)
                .OfType<EDnsExtendedDnsErrorOptionData>().Count() != 1)
            throw new InvalidDataException($"Peer {i} oversized or missing synthetic EDE");
        await WriteFrame(connections[i].GetStream(), wire, budget.Token);
        peerReplies.Add(new { peer = peers[i].ToString(), response_hex = Hex(wire) });
        if (i == 0)
            await Task.Delay(holdMs, budget.Token);
    }
    ClientObservation outcome = await clientResult;
    await Task.Delay(observationMs, budget.Token);
    bool latePeerConnection = listeners.Any(listener => listener.Pending());
    string[] latePeerData = connections.Select(connection => {
        try { return connection.GetStream().DataAvailable ? "data" : "none"; }
        catch (Exception error) { return error.GetType().Name; }
    }).ToArray();
    Console.WriteLine(JsonSerializer.Serialize(new {
        @case = spec.GetProperty("case").GetString(), client_query_hex = Hex(clientQuery),
        peer_queries = peerQueries, peer_replies = peerReplies, route = routes,
        client = outcome, late_peer_connection = latePeerConnection, late_peer_data = latePeerData,
    }));
    await server.StopAsync();
}
finally
{
    foreach (var listener in listeners)
        listener.Stop();
}
if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly =>
    assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Excluded advisory dependency loaded");
foreach (var assembly in loaded)
{
    string digest = Sha(File.ReadAllBytes(assembly.Location));
    if (digest != assemblies.Single(row => row.identity == assembly.FullName).sha256)
        throw new InvalidDataException($"Reference loaded assembly changed: {assembly.FullName}");
}

static async Task<ClientObservation> ReadClient(NetworkStream stream, CancellationToken token)
{
    byte[]? wire = null;
    try
    {
        wire = await ReadFrame(stream, token);
        if (wire is null)
            return new("eof", null, null, [], null, null);
        DnsDatagram response = Read(wire);
        object[] ede = response.EDNS?.Options
            .Select(option => option.Data).OfType<EDnsExtendedDnsErrorOptionData>()
            .Select(error => (object)new { code = (int)error.InfoCode,
                text_bytes = Encoding.UTF8.GetByteCount(error.ExtraText ?? ""),
                text_sha256 = Sha(Encoding.UTF8.GetBytes(error.ExtraText ?? "")) }).ToArray() ?? [];
        return new("response", (int)response.RCODE, response.Truncation, ede, Hex(wire), null);
    }
    catch (OperationCanceledException)
    {
        return new("timeout", null, null, [], wire is null ? null : Hex(wire),
            "OperationCanceledException");
    }
    catch (Exception error)
    {
        return new("error", null, null, [], wire is null ? null : Hex(wire),
            error.GetType().FullName);
    }
}

static async Task<byte[]?> ReadFrame(NetworkStream stream, CancellationToken token)
{
    byte[] length = new byte[2];
    int first = await stream.ReadAsync(length.AsMemory(0, 2), token);
    if (first == 0)
        return null;
    if (first == 1)
        await stream.ReadExactlyAsync(length.AsMemory(1, 1), token);
    int size = BinaryPrimitives.ReadUInt16BigEndian(length);
    if (size < 12)
        throw new InvalidDataException("Short DNS TCP frame");
    byte[] wire = new byte[size];
    await stream.ReadExactlyAsync(wire, token);
    return wire;
}

static async Task WriteFrame(NetworkStream stream, byte[] wire, CancellationToken token)
{
    byte[] prefix = new byte[2];
    BinaryPrimitives.WriteUInt16BigEndian(prefix, checked((ushort)wire.Length));
    await stream.WriteAsync(prefix, token);
    await stream.WriteAsync(wire, token);
}

static DnsDatagram Read(byte[] wire)
{
    using var memory = new MemoryStream(wire);
    DnsDatagram result = DnsDatagram.ReadFrom(memory);
    if (memory.Position != memory.Length)
        throw new InvalidDataException("Unconsumed multi-EDE DNS bytes");
    return result;
}

static byte[] Wire(DnsDatagram datagram)
{
    using var memory = new MemoryStream();
    datagram.WriteTo(memory);
    return memory.ToArray();
}

static string Hex(byte[] value) => Convert.ToHexStringLower(value);
static string Sha(byte[] value) => Convert.ToHexStringLower(SHA256.HashData(value));

public record ClientObservation(string kind, int? rcode, bool? truncation,
    object[] ede, string? response_hex, string? error_category);

public sealed class RouteProbe(App app) : IDnsAuthoritativeRequestHandler
{
    public ConcurrentQueue<string[]> Routes { get; } = new();

    public async Task<DnsDatagram?> ProcessRequestAsync(DnsDatagram request, IPEndPoint remoteEP,
        DnsTransportProtocol protocol, bool recursionAllowed)
    {
        DnsDatagram? result = await app.ProcessRequestAsync(request, remoteEP, protocol, recursionAllowed);
        Routes.Enqueue(result?.Authority.Where(record => record.Type == DnsResourceRecordType.FWD)
            .Select(record => { var target = (DnsForwarderRecordData)record.RDATA;
                return $"{target.Protocol}:{target.Forwarder}"; }).ToArray() ?? []);
        return result;
    }
}
