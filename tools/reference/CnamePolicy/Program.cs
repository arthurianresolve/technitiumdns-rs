using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

if (args.Length != 4 || new FileInfo("/proc/self/ns/net").LinkTarget == args[0])
    throw new ArgumentException("Run the probe in a separate network namespace");
CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
using var manifest = JsonDocument.Parse(File.ReadAllText(args[1]));
var assemblies = new[] { typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly }.Select(assembly =>
{
    string identity = assembly.GetName().Name!;
    string sha = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
    if (sha != manifest.RootElement.GetProperty("build_sha256").GetProperty(identity).GetString())
        throw new InvalidDataException($"Reference assembly digest mismatch: {identity}");
    return new { identity = assembly.FullName, sha256 = sha };
}).ToArray();
const int observationMs = 50;
Console.WriteLine(JsonSerializer.Serialize(new {
    process = Environment.ProcessId, runtime = Environment.Version.ToString(),
    culture = CultureInfo.CurrentCulture.Name, assemblies, observation_ms = observationMs,
}));
using var inputs = JsonDocument.Parse(File.ReadAllText(args[2]));
var spec = inputs.RootElement;
string[] chain = spec.GetProperty("chain").EnumerateArray().Select(name => name.GetString()!).ToArray();
var address = IPAddress.Parse(spec.GetProperty("address").GetString()!);
uint ttl = spec.GetProperty("ttl").GetUInt32();
ushort udpLimit = spec.GetProperty("udp_limit").GetUInt16();
var source = new Uri(spec.GetProperty("feed_url").GetString()!);
DnsResourceRecord[] full = [
    new DnsResourceRecord(chain[0], DnsResourceRecordType.CNAME, DnsClass.IN, ttl, new DnsCNAMERecordData(chain[1])),
    new DnsResourceRecord(chain[1], DnsResourceRecordType.CNAME, DnsClass.IN, ttl, new DnsCNAMERecordData(chain[2])),
    new DnsResourceRecord(chain[2], DnsResourceRecordType.A, DnsClass.IN, ttl, new DnsARecordData(address)),
];

foreach (var item in spec.GetProperty("cases").EnumerateArray())
{
    ushort id = item.GetProperty("id").GetUInt16();
    string test = item.GetProperty("name").GetString()!;
    string? blocked = item.GetProperty("blocked").GetString();
    string? allowed = item.GetProperty("allowed").GetString();
    ushort udpSize = item.GetProperty("edns").GetBoolean() ? udpLimit : (ushort)0;
    string folder = Path.Combine(args[3], id.ToString());
    Directory.CreateDirectory(folder);
    var endpoint = new IPEndPoint(IPAddress.Loopback, 54055);
    using var upstream = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(6));
    var peerQueries = new List<string>();
    var peerTask = Serve();
    await using var log = new LogManager(true, folder);
    await using var server = new DnsServer(folder, folder, endpoint, log, spec.GetProperty("server_domain").GetString()!);
    server.DnssecValidation = false;
    server.Recursion = DnsServerRecursion.Allow;
    server.EnableCachePrefetch = false;
    server.ServeStale = false;
    server.Forwarders = [new NameServerAddress(upstream.Client.LocalEndPoint!)];
    server.ForwarderRetries = 1;
    server.EnableBlocking = true;
    server.BlockingType = DnsServerBlockingType.NxDomain;
    server.AllowTxtBlockingReport = true;
    server.BlockingAnswerTtl = spec.GetProperty("block_ttl").GetUInt32();
    server.UdpPayloadSize = udpLimit;
    await server.StartAsync(true);
    if (blocked != null)
    {
        var lists = server.BlockListZoneManager;
        lists.BlockListUpdateIntervalHours = 0;
        var cachePath = lists.GetType().GetMethod("GetBlockListFilePath", BindingFlags.Instance | BindingFlags.NonPublic)!;
        string path = (string)cachePath.Invoke(lists, [source])!;
        File.WriteAllText(path, $"{blocked}\n");
        lists.BlockListUrls = [source.AbsoluteUri];
        lists.GetType().GetMethod("LoadBlockLists", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(lists, []);
    }
    if (allowed != null && !server.AllowedZoneManager.AllowZone(allowed))
        throw new InvalidOperationException($"Could not allow {allowed}");

    using var udp = new UdpClient();
    udp.Connect(endpoint);
    var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false, true, false, false,
        item.GetProperty("cd").GetBoolean(), DnsResponseCode.NoError,
        [new DnsQuestionRecord(chain[0], DnsResourceRecordType.A, DnsClass.IN)],
        udpPayloadSize: udpSize);
    byte[] queryBytes = Encode(request);
    await udp.SendAsync(queryBytes, timeout.Token);
    var wire = await udp.ReceiveAsync(timeout.Token);
    if (!wire.RemoteEndPoint.Equals(endpoint))
        throw new InvalidDataException($"Unexpected response peer: {wire.RemoteEndPoint}");
    await Task.Delay(observationMs, timeout.Token);
    await server.StopAsync();
    await timeout.CancelAsync();
    await peerTask;
    var response = Decode(wire.Buffer);
    Console.WriteLine(JsonSerializer.Serialize(new {
        id, test, question = response.Question.Single().Name,
        rcode = response.RCODE.ToString(),
        answers = response.Answer.Select(record => new {
            owner = record.Name, type = record.Type.ToString(), ttl = record.TTL,
            data = record.RDATA switch {
                DnsCNAMERecordData cname => cname.Domain,
                DnsARecordData ip => ip.Address.ToString(),
                _ => throw new InvalidDataException($"Unexpected answer type: {record.Type}"),
            }
        }),
        authority = response.Authority.Select(record => record.Type.ToString()),
        ede = response.EDNS?.Options.Select(option => {
            var error = (EDnsExtendedDnsErrorOptionData)option.Data;
            return new { code = (int)error.InfoCode, text = error.ExtraText };
        }),
        peer_queries = peerQueries,
        query_hex = Convert.ToHexStringLower(queryBytes), response_hex = Convert.ToHexStringLower(wire.Buffer),
    }));

    async Task Serve()
    {
        try
        {
            while (true)
            {
                var incoming = await upstream.ReceiveAsync(timeout.Token);
                var query = Decode(incoming.Buffer);
                var question = query.Question.Single();
                if (question.Type != DnsResourceRecordType.A || question.Class != DnsClass.IN)
                    throw new InvalidDataException("Unexpected upstream question type or class");
                string name = question.Name.ToLowerInvariant();
                int start = Array.IndexOf(chain, name);
                if (start < 0)
                    throw new InvalidDataException($"Unexpected upstream query {name}");
                peerQueries.Add(name);
                // The original forwarder uses the current question as a zone cut, so
                // it may ask separately for targets even after receiving the full chain.
                var packet = new DnsDatagram(query.Identifier, true, DnsOpcode.StandardQuery, true, false,
                    true, true, false, false, DnsResponseCode.NoError, query.Question, full[start..]);
                await upstream.SendAsync(Encode(packet), incoming.RemoteEndPoint, timeout.Token);
            }
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested)
        {
        }
    }
}
if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Advisory dependency loaded");

static byte[] Encode(DnsDatagram datagram)
{
    using var stream = new MemoryStream();
    datagram.WriteTo(stream);
    return stream.ToArray();
}

static DnsDatagram Decode(byte[] packet)
{
    using var stream = new MemoryStream(packet);
    var datagram = DnsDatagram.ReadFrom(stream);
    if (stream.Position != stream.Length)
        throw new InvalidDataException("Unexpected trailing bytes");
    return datagram;
}
