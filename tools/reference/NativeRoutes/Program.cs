using System.Collections;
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
    ? throw new FileNotFoundException("Excluded advisory dependency from native route capture") : null;
CheckAssemblies();
using var manifest = JsonDocument.Parse(File.ReadAllText(args[2]));
using var provenance = JsonDocument.Parse(File.ReadAllText(args[3]));
var hashes = manifest.RootElement.GetProperty("build_sha256");
var pins = provenance.RootElement.GetProperty("provenance").GetProperty("assemblies").EnumerateArray()
    .ToDictionary(row => row.GetProperty("identity").GetString()!, row => row.GetProperty("sha256").GetString());
foreach (var assembly in new[] { typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly,
                               typeof(IDnsServer).Assembly, typeof(App).Assembly })
{
    string name = assembly.GetName().Name!;
    string digest = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
    if (digest != pins[assembly.FullName!] ||
        (name is "DnsServerCore" or "TechnitiumLibrary.Net" && digest != hashes.GetProperty(name).GetString()))
        throw new InvalidDataException($"Reference assembly has the wrong digest: {name}");
    Emit(new { assembly = assembly.FullName, digest });
}

const int quietMs = 100;
const string apex = "lab.example.com";
const string exact = "x." + apex;
const BindingFlags fields = BindingFlags.Instance | BindingFlags.NonPublic;
Emit(new { runtime = Environment.Version.ToString(), process = Environment.ProcessId, quiet_ms = quietMs });
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(50));
var token = timeout.Token;
var endpoint = new IPEndPoint(IPAddress.Loopback, 54160);
using var first = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
using var second = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.2"), 0));
UdpClient[] clients = [first, second];
foreach (var client in clients)
    client.Connect(endpoint);

// Match peers by destination socket. Reply data are deliberately identical.
// Keep the server-wide fallback distinct from the second group's application rule.
string[] peers = ["catchall", "wildcard", "exact", "default", "native", "alternate", "fallback"];
using var sockets = new PeerSet(peers.Length);
var addresses = peers.Select((name, i) => (name, address: sockets.Items[i].Client.LocalEndPoint!.ToString()!))
    .ToDictionary(item => item.name, item => item.address);
UdpClient[] all = [.. clients, .. sockets.Items];
var pending = all.Select(socket => socket.ReceiveAsync(token).AsTask()).ToArray();

await using var log = new LogManager(true, args[0]);
await using var server = new DnsServer(args[0], args[0], endpoint, log, "ns." + apex);
server.Recursion = DnsServerRecursion.Allow;
server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
server.RandomizeName = false;
server.Forwarders = [new NameServerAddress(IPEndPoint.Parse(addresses["fallback"]))];
server.ForwarderRetries = 1;
server.ForwarderTimeout = 1000;
server.ClientTimeout = 4000;
server.UdpPayloadSize = 1232;
await server.StartAsync(true);
var internalType = typeof(DnsServer).Assembly.GetType("DnsServerCore.Dns.Applications.InternalDnsServer", true)!;
var internalServer = (IDnsServer)Activator.CreateInstance(internalType, fields | BindingFlags.Public, null,
    [server, "native-routes", args[0]], CultureInfo.InvariantCulture)!;
using var application = new App();
var observer = new Observer(application, server);
typeof(DnsApplicationManager).GetField("_dnsRequestBlockingHandlers", fields)!
    .SetValue(server.DnsApplicationManager, new IDnsRequestBlockingHandler[] { observer });
// Exercise the global fallback without the app. A successful response alone
// cannot identify a missing application route when all peer data agree.
var groups = new Dictionary<string, string> { ["127.0.0.0/8"] = "primary", ["127.0.0.2/32"] = "second" };
ushort id = 43999;
bool installed = false;
await Query("setup", "fallback", first, "probe.example.com", "cold");
typeof(DnsApplicationManager).GetField("_dnsAuthoritativeRequestHandlers", fields)!
    .SetValue(server.DnsApplicationManager, new IDnsAuthoritativeRequestHandler[] { observer });

installed = true;
var rules = new[] { Rule("*", "catchall"), Rule("*." + apex, "wildcard"), Rule(exact, "exact") };
foreach (var order in new[] { "wild-first", "exact-first" })
{
    var config = JsonSerializer.Serialize(new {
        networkGroupMap = groups,
        forwarders = peers.Take(4).Select(name => new {
            name, forwarderProtocol = "Udp", forwarderAddresses = new[] { addresses[name] }, dnssecValidation = false,
        }).ToArray(),
        groups = new[] {
            new { name = "primary", forwardings = order == "wild-first" ? rules : rules.Reverse().ToArray() },
            new { name = "second", forwardings = new[] { Rule("*", "default") } },
        },
    });
    await application.InitializeAsync(internalServer, config);
    foreach (var mode in new[] { "control", "native", "rerouted", "local", "edited" })
    {
        Configure(mode);
        foreach (var client in clients)
        {
            server.CacheZoneManager.Flush();
            foreach (var name in new[] { "outside.example.com", apex, "y." + apex, exact })
            {
                await Query(order, mode, client, name, "cold");
                await Query(order, mode, client, name, "warm");
            }
        }
    }
    if (!server.AuthZoneManager.DeleteZone(apex))
        throw new InvalidDataException("Failed to remove the fixture zone between orders");
}
await server.StopAsync();
CheckQuiet();
await timeout.CancelAsync();
CheckAssemblies();

static object Rule(string pattern, string peer) => new { domains = new[] { pattern }, forwarders = new[] { peer } };

void Configure(string mode)
{
    var manager = server.AuthZoneManager;
    if (mode == "native")
    {
        var zone = manager.CreateForwarderZone(apex, DnsTransportProtocol.Udp, addresses["native"],
            false, DnsForwarderRecordProxyType.NoProxy, null!, 0, null!, null!, null!)
            ?? throw new InvalidDataException("Duplicate forwarder");
        zone.Notify = AuthZoneNotify.None;
    }
    if (mode is "rerouted" or "local")
    {
        string peer = mode == "rerouted" ? "alternate" : "native";
        manager.SetRecord(apex, new DnsResourceRecord(apex, RecordType.FWD, DnsClass.IN, 0,
            new DnsForwarderRecordData(DnsTransportProtocol.Udp, addresses[peer], false,
                DnsForwarderRecordProxyType.NoProxy, null!, 0, null!, null!, 0)));
    }
    if (mode is "local" or "edited")
        manager.SetRecord(apex, Address(exact, mode == "local" ? 2 : 3));
}

async Task Query(string order, string mode, UdpClient socket, string name, string phase)
{
    var question = new DnsQuestionRecord(name, RecordType.A, DnsClass.IN);
    var request = new DnsDatagram(++id, false, DnsOpcode.StandardQuery, false, false, true, false,
        false, false, DnsResponseCode.NoError, [question], udpPayloadSize: server.UdpPayloadSize);
    var wire = Wire(request);
    var upstream = new List<object>();
    var clientEP = (IPEndPoint)socket.Client.LocalEndPoint!;
    CheckQuiet();
    string? before = observer.Cached(request);
    await socket.SendAsync(wire, token);
    while (true)
    {
        var ready = await Task.WhenAny(pending);
        int index = Array.IndexOf(pending, ready);
        var packet = await ready;
        pending[index] = all[index].ReceiveAsync(token).AsTask();
        var dns = Read(packet.Buffer);
        if (!IPAddress.IsLoopback(packet.RemoteEndPoint.Address) || dns.OPCODE != DnsOpcode.StandardQuery ||
            dns.IsResponse != (index < clients.Length) || !dns.Question.Single().Equals(question))
            throw new InvalidDataException($"Uncorrelated UDP packet for {id}");
        if (index >= clients.Length)
        {
            if (!dns.RecursionDesired || upstream.Count >= 4 || dns.GetEDnsClientSubnetOption(noShadow: true) is not null)
                throw new InvalidDataException($"Unexpected upstream work for {id}");
            var reply = Wire(new DnsDatagram(dns.Identifier, true, DnsOpcode.StandardQuery,
                false, false, true, true, false, false, DnsResponseCode.NoError, dns.Question, [Address(name, 2)]));
            await all[index].SendAsync(reply, packet.RemoteEndPoint, token);
            upstream.Add(new {
                peer = peers[index - clients.Length], query_hex = Convert.ToHexStringLower(packet.Buffer),
                response_hex = Convert.ToHexStringLower(reply)
            });
            continue;
        }
        if (all[index] != socket || dns.Identifier != id || !packet.RemoteEndPoint.Equals(endpoint))
            throw new InvalidDataException($"Wrong client response for {id}");
        await Task.Delay(quietMs, token);
        var app = new List<object>();
        while (observer.Routes.TryDequeue(out var route))
        {
            Correlate(route.Request, route.Client);
            var subnet = route.Request.GetEDnsClientSubnetOption();
            if (subnet is null || route.Request.GetEDnsClientSubnetOption(noShadow: true) is not null ||
                route.Response?.Authority.Single().RDATA is not DnsForwarderRecordData fwd ||
                fwd.Protocol != DnsTransportProtocol.Udp || fwd.DnssecValidation)
                throw new InvalidDataException($"Unexpected app route for {id}");
            string shadow = $"{subnet.Address}/{subnet.SourcePrefixLength}";
            string peer = addresses.Single(pair => pair.Value == fwd.Forwarder).Key;
            // Each configured forwarding contains a single domain. Read the
            // match again from that group and cross-check the actual target.
            var entries = (IDictionary)typeof(App).GetField("_groups", fields)!.GetValue(application)!;
            object group = entries[groups[shadow]]!;
            object?[] values = [name, null, null];
            if (!(bool)group.GetType().GetMethod("TryGetForwarderRecords")!.Invoke(group, values)! ||
                ((IReadOnlyList<DnsForwarderRecordData>)values[1]!).Single().Forwarder != fwd.Forwarder)
                throw new InvalidDataException($"Unexplained app route for {id}");
            app.Add(new { rule = (string)values[2]!, peer, shadow });
        }

        var dispatch = new List<ushort>();
        DnsDatagram cacheKey = request;
        while (observer.Dispatches.TryDequeue(out var item))
        {
            Correlate(item.Request, item.Client);
            dispatch.Add(item.Request.Identifier);
            // At dispatch the live request includes any app-only subnet.
            cacheKey = item.Request;
            before = item.Before;
        }
        CheckQuiet();
        Emit(new {
            id, case_id = "S05-FORWARD-001", order, mode, client = clientEP.Address.ToString(), name, phase,
            query_hex = Convert.ToHexStringLower(wire), response_hex = Convert.ToHexStringLower(packet.Buffer),
            upstream, dispatch_ids = dispatch, cache_before = before, cache_after = observer.Cached(cacheKey), app
        });
        return;
    }

    void Correlate(DnsDatagram observed, IPEndPoint client)
    {
        if (observed.Identifier != id || !client.Equals(clientEP) || !observed.Question.Single().Equals(question))
            throw new InvalidDataException($"Uncorrelated observer event for {id}");
    }
}

void CheckQuiet()
{
    token.ThrowIfCancellationRequested();
    var handlers = server.DnsApplicationManager.DnsAuthoritativeRequestHandlers;
    if (pending.Any(task => task.IsCompleted) || !observer.Routes.IsEmpty || !observer.Dispatches.IsEmpty ||
        server.DnsApplicationManager.DnsRequestBlockingHandlers.Single() != observer ||
        (installed ? handlers.Single() != observer : handlers.Count != 0))
        throw new InvalidDataException($"Late traffic, pending event or absent observer at {id}");
}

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

sealed class PeerSet(int count) : IDisposable
{
    public UdpClient[] Items { get; } = Enumerable.Range(54161, count)
        .Select(port => new UdpClient(new IPEndPoint(IPAddress.Loopback, port))).ToArray();

    public void Dispose()
    {
        foreach (var peer in Items)
            peer.Dispose();
    }
}

sealed class Observer(App app, DnsServer server) : IDnsAuthoritativeRequestHandler, IDnsRequestBlockingHandler
{
    public ConcurrentQueue<(DnsDatagram Request, IPEndPoint Client, DnsDatagram? Response)> Routes { get; } = new();
    public ConcurrentQueue<(DnsDatagram Request, IPEndPoint Client, string? Before)> Dispatches { get; } = new();

    public string? Cached(DnsDatagram request) => server.CacheZoneManager.Query(request)?.Answer
        .Select(record => (record.RDATA as DnsARecordData)?.Address.ToString()).SingleOrDefault(address => address is not null);

    public async Task<DnsDatagram?> ProcessRequestAsync(DnsDatagram request, IPEndPoint remoteEP,
        DnsTransportProtocol protocol, bool isRecursionAllowed)
    {
        var response = await app.ProcessRequestAsync(request, remoteEP, protocol, isRecursionAllowed);
        Routes.Enqueue((request, remoteEP, response));
        return response;
    }

    // DnsServer.cs:4774 enters ProcessRecursiveQueryAsync via IsAllowedAsync,
    // including warm hits. Leave application blocking and resolution unchanged.
    public Task<bool> IsAllowedAsync(DnsDatagram request, IPEndPoint remoteEP)
    {
        Dispatches.Enqueue((request, remoteEP, Cached(request)));
        return Task.FromResult(false);
    }

    public Task<DnsDatagram?> ProcessRequestAsync(DnsDatagram request, IPEndPoint remoteEP)
        => Task.FromResult<DnsDatagram?>(null);
}
