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
using TechnitiumLibrary.Net;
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
    ? throw new FileNotFoundException("Excluded advisory dependency from referral capture") : null;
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

const int quietMs = 100;
const string apex = "lab.example.com";
const string host = "host." + apex;
const string primary = "ns." + apex;
const string forward = "fwd.example.com";
Emit(new { runtime = Environment.Version.ToString(), process = Environment.ProcessId, quiet_ms = quietMs });

using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
var token = timeout.Token;
var endpoint = new IPEndPoint(IPAddress.Loopback, 54259);
using var allow = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
using var deny = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.2"), 0));
using var childPeer = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.19"), 53));
using var defaultPeer = new UdpClient(new IPEndPoint(IPAddress.Loopback, 54260));
using var nativePeer = new UdpClient(new IPEndPoint(IPAddress.Loopback, 54261));
allow.Connect(endpoint);
deny.Connect(endpoint);
UdpClient[] sockets = [allow, deny, defaultPeer, nativePeer, childPeer];
var pending = sockets.Select(socket => socket.ReceiveAsync(token).AsTask()).ToArray();

await using var log = new LogManager(true, args[0]);
await using var server = new DnsServer(args[0], args[0], endpoint, log, primary);
server.Recursion = DnsServerRecursion.UseSpecifiedNetworkACL;
server.RecursionNetworkACL = [NetworkAccessControl.Parse("127.0.0.1/32"), NetworkAccessControl.Parse("!127.0.0.2/32")];
server.QnameMinimization = false;
server.ResolverRetries = 1;
server.ResolverTimeout = 1000;
server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
server.RandomizeName = false;
server.Forwarders = [new NameServerAddress(defaultPeer.Client.LocalEndPoint!)];
server.ForwarderRetries = 1;
server.ForwarderTimeout = 1000;
server.ClientTimeout = 4000;
server.UdpPayloadSize = 1232;
await server.StartAsync(true);
var observer = new DispatchObserver();
typeof(DnsApplicationManager).GetField("_dnsRequestBlockingHandlers", BindingFlags.Instance | BindingFlags.NonPublic)!
    .SetValue(server.DnsApplicationManager, new IDnsRequestBlockingHandler[] { observer });

var manager = server.AuthZoneManager;
var zone = manager.CreatePrimaryZone(apex, false) ?? throw new InvalidDataException("Duplicate primary");
zone.Notify = AuthZoneNotify.None;
manager.SetRecord(apex, Address(host, 2));
manager.SetRecord(apex, new DnsResourceRecord("ns.child." + apex, RecordType.A, DnsClass.IN, 60,
    new DnsARecordData(((IPEndPoint)childPeer.Client.LocalEndPoint!).Address)));
manager.SetRecord(apex, new DnsResourceRecord("child." + apex, RecordType.NS, DnsClass.IN, 60,
    new DnsNSRecordData("ns.child." + apex)));
if (manager.CreateForwarderZone(forward, DnsTransportProtocol.Udp, nativePeer.Client.LocalEndPoint!.ToString()!,
        false, DnsForwarderRecordProxyType.NoProxy, null!, 0, null!, null!, null!) is null)
    throw new InvalidDataException("Duplicate forwarder");

ushort id = 46000;
foreach (var client in new[] { allow, deny })
foreach (bool rd in new[] { false, true })
{
    server.CacheZoneManager.Flush();
    foreach (var name in new[] { host, "outside.example.com", "x.child." + apex, "miss." + forward })
    {
        await Query(client, name, rd, "cold");
        await Query(client, name, rd, "repeat");
    }
}
await server.StopAsync();
CheckQuiet();
await timeout.CancelAsync();
CheckAssemblies();

async Task Query(UdpClient client, string name, bool rd, string phase)
{
    var question = new DnsQuestionRecord(name, RecordType.A, DnsClass.IN);
    var request = new DnsDatagram(++id, false, DnsOpcode.StandardQuery, false, false, rd, false,
        false, false, DnsResponseCode.NoError, [question], udpPayloadSize: server.UdpPayloadSize);
    string? CachedAddress() => server.CacheZoneManager.Query(request)?.Answer
        .Select(record => (record.RDATA as DnsARecordData)?.Address.ToString()).SingleOrDefault(address => address is not null);
    string? before = CachedAddress();
    var wire = Wire(request);
    var upstream = new List<object>();
    CheckQuiet();
    await client.SendAsync(wire, token);
    while (true)
    {
        var ready = await Task.WhenAny(pending);
        int index = Array.IndexOf(pending, ready);
        var packet = await ready;
        pending[index] = sockets[index].ReceiveAsync(token).AsTask();
        var dns = Read(packet.Buffer);
        if (!IPAddress.IsLoopback(packet.RemoteEndPoint.Address) || dns.OPCODE != DnsOpcode.StandardQuery ||
            dns.IsResponse != (index < 2) || !dns.Question.Single().Equals(question))
            throw new InvalidDataException($"Uncorrelated UDP packet for {id}");
        if (index < 2)
        {
            if (sockets[index] != client || dns.Identifier != id || !packet.RemoteEndPoint.Equals(endpoint))
                throw new InvalidDataException($"Wrong client response for {id}");
            await Task.Delay(quietMs, token);
            var dispatch = new List<ushort>();
            while (observer.Events.TryDequeue(out var entry))
            {
                if (entry.Id != id || !entry.Client.Equals(client.Client.LocalEndPoint) || !entry.Questions.Single().Equals(question))
                    throw new InvalidDataException($"Uncorrelated recursive entry for {id}");
                dispatch.Add(entry.Id);
            }
            CheckQuiet();
            Emit(new {
                id, case_id = "S06-REFERRAL-001", client = ((IPEndPoint)client.Client.LocalEndPoint!).Address.ToString(),
                name, rd, phase, query_hex = Convert.ToHexStringLower(wire),
                response_hex = Convert.ToHexStringLower(packet.Buffer), upstream,
                dispatch_ids = dispatch, cache_before = before, cache_after = CachedAddress()
            });
            return;
        }

        bool child = sockets[index] == childPeer;
        if (dns.RecursionDesired == child || upstream.Count >= 4)
            throw new InvalidDataException($"Unexpected upstream work for {id}");
        var reply = Wire(new DnsDatagram(dns.Identifier, true, DnsOpcode.StandardQuery,
            child, false, dns.RecursionDesired, !child, false, false, DnsResponseCode.NoError, dns.Question,
            [Address(name, child ? 7 : sockets[index] == nativePeer ? 8 : 9)]));
        await sockets[index].SendAsync(reply, packet.RemoteEndPoint, token);
        upstream.Add(new {
            peer = child ? "child" : sockets[index] == nativePeer ? "native" : "default",
            query_hex = Convert.ToHexStringLower(packet.Buffer), response_hex = Convert.ToHexStringLower(reply)
        });
    }
}

void CheckQuiet()
{
    token.ThrowIfCancellationRequested();
    if (pending.Any(task => task.IsCompleted) || !observer.Events.IsEmpty ||
        server.DnsApplicationManager.DnsRequestBlockingHandlers.Single() != observer)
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
