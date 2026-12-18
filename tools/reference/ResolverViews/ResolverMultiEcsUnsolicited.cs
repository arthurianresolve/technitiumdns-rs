using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using AdvancedForwarding;
using DnsServerCore;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using DnsServerCore.Dns.Applications;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverMultiEcsUnsolicited
{
    public static async Task CaptureAsync(JsonElement spec, string directory, object assemblies)
    {
        string name = spec.GetProperty("name").GetString()!;
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        ushort limit = spec.GetProperty("udp_limit").GetUInt16();
        uint ttl = spec.GetProperty("ttl").GetUInt32();
        int holdMs = spec.GetProperty("hold_ms").GetInt32();
        int warmSettleMs = spec.GetProperty("warm_settle_ms").GetInt32();
        int observationMs = spec.GetProperty("observation_ms").GetInt32();
        var serverEndpoint = IPEndPoint.Parse(spec.GetProperty("server").GetString()!);
        var clientAddresses = spec.GetProperty("clients").EnumerateArray()
            .Select(value => IPAddress.Parse(value.GetString()!)).ToArray();
        var peerEndpoints = spec.GetProperty("peers").EnumerateArray()
            .Select(value => IPEndPoint.Parse(value.GetString()!)).ToArray();
        if (clientAddresses.Length != 2 || peerEndpoints.Length != 2 ||
            clientAddresses[0].Equals(clientAddresses[1]) || peerEndpoints[0].Equals(peerEndpoints[1]))
            throw new InvalidDataException("Invalid multi-target unsolicited ECS fixture");
        var ecsAddress = IPAddress.Parse(spec.GetProperty("ecs_address").GetString()!);
        byte ecsSource = spec.GetProperty("ecs_source").GetByte();
        byte ecsScope = spec.GetProperty("ecs_scope").GetByte();
        var scopedAnswer = IPAddress.Parse(spec.GetProperty("scoped_answer").GetString()!);
        bool allInvalid = spec.TryGetProperty("all_invalid", out var allInvalidValue) &&
            allInvalidValue.GetBoolean();
        var secondAnswer = allInvalid ? scopedAnswer :
            IPAddress.Parse(spec.GetProperty("plain_answer").GetString()!);
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        using var peer0 = new UdpClient(peerEndpoints[0]);
        using var peer1 = new UdpClient(peerEndpoints[1]);
        using var client0 = new UdpClient(new IPEndPoint(clientAddresses[0], 0));
        using var client1 = new UdpClient(new IPEndPoint(clientAddresses[1], 0));
        using var control0 = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var control1 = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        UdpClient[] peers = [peer0, peer1];
        UdpClient[] clients = [client0, client1];
        UdpClient[] controls = [control0, control1];
        foreach (var client in clients)
            client.Connect(serverEndpoint);

        await using var log = new LogManager(true, directory);
        await using var server = new DnsServer(directory, directory, serverEndpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        server.EDnsClientSubnet = false;
        server.ForwarderRetries = 1;
        server.ForwarderTimeout = 1000;
        server.ClientTimeout = 4000;
        server.UdpPayloadSize = limit;
        await server.StartAsync(true);

        var internalServerType = typeof(DnsServer).Assembly.GetType("DnsServerCore.Dns.Applications.InternalDnsServer", true)!;
        var internalServer = (IDnsServer)Activator.CreateInstance(internalServerType,
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic |
            System.Reflection.BindingFlags.Public, null,
            [server, "multi-ecs-unsolicited-capture", directory], CultureInfo.InvariantCulture)!;
        using var app = new App();
        string appConfig = JsonSerializer.Serialize(new {
            networkGroupMap = new Dictionary<string, string> { ["127.0.0.0/8"] = "one" },
            forwarders = new[] { new {
                name = "both", forwarderProtocol = "Udp",
                forwarderAddresses = peerEndpoints.Select(peer => peer.ToString()).ToArray(),
                dnssecValidation = false,
            } },
            groups = new[] { new {
                name = "one",
                forwardings = new[] { new { domains = new[] { name }, forwarders = new[] { "both" } } },
            } },
        });
        await app.InitializeAsync(internalServer, appConfig);
        var routeObserver = new RouteObserver(app);
        typeof(DnsApplicationManager).GetField("_dnsAuthoritativeRequestHandlers",
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!
            .SetValue(server.DnsApplicationManager, new IDnsAuthoritativeRequestHandler[] { routeObserver });
        if (server.DnsApplicationManager.DnsAuthoritativeRequestHandlers.Count != 1)
            throw new InvalidDataException("Original server did not register the route observer");

        for (int index = 0; index < peers.Length; index++)
        {
            byte[] marker = [(byte)0x73, (byte)0x35, (byte)(0x80 + index)];
            await controls[index].SendAsync(marker, peerEndpoints[index], timeout.Token);
            var observed = await peers[index].ReceiveAsync(timeout.Token);
            if (!observed.Buffer.AsSpan().SequenceEqual(marker) ||
                !observed.RemoteEndPoint.Equals(controls[index].Client.LocalEndPoint))
                throw new InvalidDataException("Multi-target peer observer control failed");
        }

        var firstRequest = Request(firstId);
        var firstClientReply = client0.ReceiveAsync(timeout.Token).AsTask();
        var firstPeerQueries = peers.Select(peer => peer.ReceiveAsync(timeout.Token).AsTask()).ToArray();
        await client0.SendAsync(Wire(firstRequest), timeout.Token);
        await Task.WhenAll(firstPeerQueries);
        if (firstClientReply.IsCompleted)
            throw new InvalidDataException("First client replied before both peers received the query");
        var firstQueries = firstPeerQueries.Select((task, index) => {
            var query = Read(task.Result.Buffer);
            if (query.IsResponse || query.Question.Count != 1 || !query.Question.Single().Equals(question))
                throw new InvalidDataException("Multi-target forwarded question differs");
            return new { peer = peerEndpoints[index].ToString(),
                requester = task.Result.RemoteEndPoint.ToString(),
                query_hex = Convert.ToHexStringLower(task.Result.Buffer), query };
        }).ToArray();
        var scopedResponse = Reply(firstQueries[0].query, scopedAnswer, true);
        await peer0.SendAsync(Wire(scopedResponse), firstPeerQueries[0].Result.RemoteEndPoint, timeout.Token);
        var delay = Task.Delay(holdMs, timeout.Token);
        bool answeredBeforeSecondPeer = await Task.WhenAny(firstClientReply, delay) == firstClientReply;
        var secondResponse = Reply(firstQueries[1].query, secondAnswer, allInvalid);
        await peer1.SendAsync(Wire(secondResponse), firstPeerQueries[1].Result.RemoteEndPoint, timeout.Token);
        var firstReceived = await firstClientReply;
        await Task.Delay(warmSettleMs, timeout.Token);

        var warmRequest = Request(checked((ushort)(firstId + 1)));
        var warmClientReply = client1.ReceiveAsync(timeout.Token).AsTask();
        var pending = peers.Select(peer => peer.ReceiveAsync(timeout.Token).AsTask()).ToArray();
        await client1.SendAsync(Wire(warmRequest), timeout.Token);
        var warmPeers = new List<object>();
        while (!warmClientReply.IsCompleted)
        {
            var finished = await Task.WhenAny(warmClientReply, pending[0], pending[1]);
            if (finished == warmClientReply)
                break;
            int index = finished == pending[0] ? 0 : 1;
            var forwarded = await pending[index];
            if (warmPeers.Count >= 4)
                throw new InvalidDataException("Unbounded multi-target warm peer work");
            var query = Read(forwarded.Buffer);
            if (query.IsResponse || query.Question.Count != 1 || !query.Question.Single().Equals(question))
                throw new InvalidDataException("Unexpected multi-target warm peer question");
            var reply = Reply(query, secondAnswer, false);
            byte[] replyBytes = Wire(reply);
            await peers[index].SendAsync(replyBytes, forwarded.RemoteEndPoint, timeout.Token);
            warmPeers.Add(new { peer = peerEndpoints[index].ToString(),
                requester = forwarded.RemoteEndPoint.ToString(),
                query_hex = Convert.ToHexStringLower(forwarded.Buffer),
                response_hex = Convert.ToHexStringLower(replyBytes) });
            pending[index] = peers[index].ReceiveAsync(timeout.Token).AsTask();
        }
        var warmReceived = await warmClientReply;
        var quiet = Task.Delay(observationMs, timeout.Token);
        if (pending.Any(task => task.IsCompleted) ||
            await Task.WhenAny(pending[0], pending[1], quiet) != quiet)
            throw new InvalidDataException("Multi-target peer request arrived after warm lookup");

        var cacheQuery = Request(0);
        var cached = server.CacheZoneManager.Query(cacheQuery);
        var cachedAnswer = cached?.Answer.SingleOrDefault(record => record.Type == DnsResourceRecordType.A);
        var cachedEcs = cached?.GetEDnsClientSubnetOption();
        await server.StopAsync();
        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly =>
            assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");
        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = CultureInfo.CurrentCulture.Name, assemblies,
            path = "DnsServer UDP/AdvancedForwarding multi-target",
            case_id = spec.GetProperty("case").GetString(),
            peer_observer_control = true, ecs_enabled = server.EDnsClientSubnet,
            route_traces = routeObserver.Traces.ToArray(),
            hold_ms = holdMs, answered_before_second_peer = answeredBeforeSecondPeer,
            warm_settle_ms = warmSettleMs, observation_ms = observationMs,
            first = new { client = client0.Client.LocalEndPoint!.ToString(), id = firstId,
                query_hex = Convert.ToHexStringLower(Wire(firstRequest)),
                response_hex = Convert.ToHexStringLower(firstReceived.Buffer) },
            warm = new { client = client1.Client.LocalEndPoint!.ToString(), id = warmRequest.Identifier,
                query_hex = Convert.ToHexStringLower(Wire(warmRequest)),
                response_hex = Convert.ToHexStringLower(warmReceived.Buffer),
                peer_requests = warmPeers },
            first_peers = firstQueries.Select((row, index) => new {
                row.peer, row.requester, row.query_hex,
                response_hex = Convert.ToHexStringLower(Wire(index == 0 ? scopedResponse : secondResponse))
            }).ToArray(),
            cache_lookup = new {
                address = (cachedAnswer?.RDATA as DnsARecordData)?.Address.ToString(),
                ttl = cachedAnswer?.TTL,
                ecs_source = cachedEcs?.SourcePrefixLength,
                ecs_scope = cachedEcs?.ScopePrefixLength,
            },
        }));

        DnsDatagram Request(ushort id) => new(id, false, DnsOpcode.StandardQuery, false,
            false, true, false, false, false, DnsResponseCode.NoError,
            [question], udpPayloadSize: limit);
        DnsDatagram Reply(DnsDatagram query, IPAddress address, bool scoped) => new(
            query.Identifier, true, DnsOpcode.StandardQuery, false, false,
            query.RecursionDesired, true, false, false, DnsResponseCode.NoError, query.Question,
            [new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, ttl,
                new DnsARecordData(address))], udpPayloadSize: limit,
            options: scoped ? EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(
                ecsSource, ecsScope, ecsAddress) : null);
    }

    private static byte[] Wire(DnsDatagram packet)
    {
        using var output = new MemoryStream();
        packet.WriteTo(output);
        return output.ToArray();
    }

    private static DnsDatagram Read(byte[] data)
    {
        using var input = new MemoryStream(data);
        var packet = DnsDatagram.ReadFrom(input);
        if (input.Position != input.Length)
            throw new InvalidDataException("Unconsumed multi-target unsolicited ECS packet bytes");
        return packet;
    }
}
