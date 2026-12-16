using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text.Json;
using AdvancedForwarding;
using DnsServerCore;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using DnsServerCore.Dns.Applications;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverEcsJoint
{
    public static async Task CaptureAsync(JsonElement spec, int trialIndex, string config, object assemblies)
    {
        var trial = spec.GetProperty("trials")[trialIndex];
        string name = spec.GetProperty("name").GetString()!;
        uint ttl = spec.GetProperty("ttl").GetUInt32();
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        ushort udpLimit = spec.GetProperty("udp_limit").GetUInt16();
        int quietMs = spec.GetProperty("quiet_ms").GetInt32();
        var serverEndpoint = IPEndPoint.Parse(spec.GetProperty("server").GetString()!);
        var clientAddresses = spec.GetProperty("clients").EnumerateArray()
            .Select(value => IPAddress.Parse(value.GetString()!)).ToArray();
        var peerEndpoints = spec.GetProperty("peers").EnumerateArray()
            .Select(value => IPEndPoint.Parse(value.GetString()!)).ToArray();
        var answers = spec.GetProperty("answers").EnumerateArray()
            .Select(value => IPAddress.Parse(value.GetString()!)).ToArray();
        int[] order = trial.GetProperty("order").EnumerateArray().Select(value => value.GetInt32()).ToArray();
        if (clientAddresses.Length != 2 || peerEndpoints.Length != 2 || answers.Length != 2 ||
            order.Length != 2 || order.Distinct().Count() != 2 || order.Any(value => value is < 0 or > 1))
            throw new InvalidDataException("Joint ECS fixture needs two distinct views");
        var ecsAddress = IPAddress.Parse(spec.GetProperty("ecs_address").GetString()!);
        byte ecsSource = spec.GetProperty("ecs_source").GetByte();
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var peer0 = new UdpClient(peerEndpoints[0]);
        using var peer1 = new UdpClient(peerEndpoints[1]);
        using var control = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var client0 = new UdpClient(new IPEndPoint(clientAddresses[0], 0));
        using var client1 = new UdpClient(new IPEndPoint(clientAddresses[1], 0));
        UdpClient[] peers = [peer0, peer1];
        UdpClient[] clients = [client0, client1];
        foreach (var client in clients)
            client.Connect(serverEndpoint);
        foreach (var peer in peers)
        {
            byte[] marker = [0x73, 0x35, 0x65];
            await control.SendAsync(marker, (IPEndPoint)peer.Client.LocalEndPoint!, timeout.Token);
            var observed = await peer.ReceiveAsync(timeout.Token);
            if (!observed.Buffer.AsSpan().SequenceEqual(marker) ||
                !observed.RemoteEndPoint.Equals(control.Client.LocalEndPoint))
                throw new InvalidDataException("Joint ECS peer observer control failed");
        }

        await using var log = new LogManager(true, config);
        await using var server = new DnsServer(config, config, serverEndpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EDnsClientSubnet = true;
        server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        server.ForwarderRetries = 1;
        server.ForwarderTimeout = 1000;
        server.ClientTimeout = 4000;
        server.UdpPayloadSize = udpLimit;
        await server.StartAsync(true);

        var internalServerType = typeof(DnsServer).Assembly.GetType(
            "DnsServerCore.Dns.Applications.InternalDnsServer", true)!;
        var internalServer = (IDnsServer)Activator.CreateInstance(internalServerType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public, null,
            [server, "ecs-joint-capture", config], CultureInfo.InvariantCulture)!;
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
        typeof(DnsApplicationManager).GetField("_dnsAuthoritativeRequestHandlers",
            BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(server.DnsApplicationManager, new IDnsAuthoritativeRequestHandler[] { routeObserver });
        if (server.DnsApplicationManager.DnsAuthoritativeRequestHandlers.Count != 1)
            throw new InvalidDataException("Joint ECS forwarding observer was not registered");

        var requests = Enumerable.Range(0, 2).Select(index => new DnsDatagram(
            (ushort)(firstId + index), false, DnsOpcode.StandardQuery,
            false, false, true, false, false, false, DnsResponseCode.NoError,
            [question], udpPayloadSize: udpLimit,
            options: EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(ecsSource, 0, ecsAddress))).ToArray();
        var pending = peers.Select(peer => peer.ReceiveAsync(timeout.Token).AsTask()).ToArray();
        var rows = new List<object>();
        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = CultureInfo.CurrentCulture.Name, assemblies,
            case_id = spec.GetProperty("case").GetString(), trial = trial.GetProperty("id").GetString(),
            order, peer_observer_control = true, quiet_ms = quietMs,
        }));

        foreach (string phase in new[] { "cold", "warm" })
        {
            foreach (int view in order)
            {
                byte[] requestBytes = Wire(requests[view]);
                await clients[view].SendAsync(requestBytes, timeout.Token);
                var replyTask = clients[view].ReceiveAsync(timeout.Token).AsTask();
                var peerArrived = Task.WhenAny(pending);
                UdpReceiveResult? forwarded = null;
                byte[]? peerResponse = null;
                int? peerIndex = null;
                if (await Task.WhenAny(replyTask, peerArrived) == peerArrived)
                {
                    var completed = await peerArrived;
                    peerIndex = Array.IndexOf(pending, completed);
                    if (peerIndex is < 0 or > 1)
                        throw new InvalidDataException("Joint ECS peer observer lost its socket");
                    forwarded = await completed;
                    var upstream = Read(forwarded.Value.Buffer);
                    if (upstream.IsResponse || !upstream.RecursionDesired ||
                        upstream.Question.Count != 1 || !upstream.Question.Single().Equals(question))
                        throw new InvalidDataException("Joint ECS peer query differed from the client question");
                    peerResponse = Wire(new DnsDatagram(upstream.Identifier, true,
                        DnsOpcode.StandardQuery, false, false, true, true, false, false,
                        DnsResponseCode.NoError, [question],
                        [new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN,
                            ttl, new DnsARecordData(answers[peerIndex.Value]))]));
                    await peers[peerIndex.Value].SendAsync(peerResponse, forwarded.Value.RemoteEndPoint, timeout.Token);
                    pending[peerIndex.Value] = peers[peerIndex.Value].ReceiveAsync(timeout.Token).AsTask();
                }
                var clientPacket = await replyTask;
                var reply = Read(clientPacket.Buffer);
                if (!clientPacket.RemoteEndPoint.Equals(serverEndpoint) || reply.Identifier != requests[view].Identifier ||
                    reply.Question.Count != 1 || !reply.Question.Single().Equals(question))
                    throw new InvalidDataException("Joint ECS client reply was not correlated");
                var selected = reply.Answer.SingleOrDefault(record => record.Type == DnsResourceRecordType.A);
                rows.Add(new {
                    phase, view, client = clientAddresses[view].ToString(),
                    client_source_address = ((IPEndPoint)clients[view].Client.LocalEndPoint!).Address.ToString(),
                    reply_peer = clientPacket.RemoteEndPoint.ToString(),
                    query_id = requests[view].Identifier, query_hex = Convert.ToHexStringLower(requestBytes),
                    query_public_ecs = requests[view].GetEDnsClientSubnetOption(true)?.ToString(),
                    response_hex = Convert.ToHexStringLower(clientPacket.Buffer),
                    response_address = (selected?.RDATA as DnsARecordData)?.Address.ToString(),
                    response_ttl = selected?.TTL,
                    response_public_ecs = reply.GetEDnsClientSubnetOption(true)?.ToString(),
                    peer_requests = forwarded is null ? 0 : 1,
                    peer_index = peerIndex,
                    peer_query_hex = forwarded is null ? null : Convert.ToHexStringLower(forwarded.Value.Buffer),
                    peer_query_public_ecs = forwarded is null ? null :
                        Read(forwarded.Value.Buffer).GetEDnsClientSubnetOption(true)?.ToString(),
                    peer_requester = forwarded?.RemoteEndPoint.ToString(),
                    peer_response_hex = peerResponse is null ? null : Convert.ToHexStringLower(peerResponse),
                });
            }
        }
        var quiet = Task.Delay(quietMs, timeout.Token);
        if (pending.Any(task => task.IsCompleted) || await Task.WhenAny(Task.WhenAny(pending), quiet) != quiet)
            throw new InvalidDataException("Joint ECS unexpected peer query after warm replies");

        var stored = new List<DnsResourceRecord>();
        server.CacheZoneManager.ListAllRecords(name, stored);
        var entries = stored.Where(record => record.Type == DnsResourceRecordType.A)
            .Select(record => new {
                marker = record.Tag?.GetType().GetProperty("EDnsClientSubnet")?.GetValue(record.Tag)?.ToString(),
                address = (record.RDATA as DnsARecordData)?.Address.ToString(),
                expired = record.IsExpired(false),
            }).OrderBy(record => record.marker, StringComparer.Ordinal).ToArray();
        var cacheByView = clientAddresses.Select(address => {
            if (!routeObserver.Requests.TryGetValue(address.ToString(), out var request))
                throw new InvalidDataException("Joint ECS missing app observer request");
            var reply = server.CacheZoneManager.Query(request);
            return reply?.Answer.Select(record => (record.RDATA as DnsARecordData)?.Address.ToString())
                .FirstOrDefault(value => value is not null);
        }).ToArray();
        await server.StopAsync();
        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");
        Console.WriteLine(JsonSerializer.Serialize(new {
            routes = routeObserver.Traces.ToArray(), rows, entries, cache_by_view = cacheByView,
        }));
    }

    private static byte[] Wire(DnsDatagram packet)
    {
        using var stream = new MemoryStream();
        packet.WriteTo(stream);
        return stream.ToArray();
    }

    private static DnsDatagram Read(byte[] data)
    {
        using var stream = new MemoryStream(data);
        var packet = DnsDatagram.ReadFrom(stream);
        if (stream.Position != stream.Length)
            throw new InvalidDataException("Joint ECS packet left unconsumed bytes");
        return packet;
    }
}
