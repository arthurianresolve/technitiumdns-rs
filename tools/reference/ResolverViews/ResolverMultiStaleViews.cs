using System.Diagnostics;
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

internal static class ResolverMultiStaleViews
{
    public static async Task CaptureAsync(JsonElement spec, int index, string directory, object assemblies)
    {
        var trial = spec.GetProperty("trials")[index];
        int[] order = trial.GetProperty("order").EnumerateArray().Select(value => value.GetInt32()).ToArray();
        string name = spec.GetProperty("name").GetString()!;
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        var serverEndpoint = IPEndPoint.Parse(spec.GetProperty("server").GetString()!);
        var clientEndpoints = spec.GetProperty("clients").EnumerateArray()
            .Select(value => IPEndPoint.Parse(value.GetString()!)).ToArray();
        var peerEndpoints = spec.GetProperty("peers").EnumerateArray()
            .Select(value => IPEndPoint.Parse(value.GetString()!)).ToArray();
        if (order.Length != 2 || order.Distinct().Count() != 2 || order.Any(value => value is < 0 or > 1) ||
            clientEndpoints.Length != 2 || clientEndpoints[0].Address.Equals(clientEndpoints[1].Address) ||
            peerEndpoints.Length != 2 || peerEndpoints[0].Equals(peerEndpoints[1]))
            throw new InvalidDataException("Invalid multi-target stale view fixture");

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using var peer0 = new UdpClient(peerEndpoints[0]);
        using var peer1 = new UdpClient(peerEndpoints[1]);
        using var client0 = new UdpClient(clientEndpoints[0]);
        using var client1 = new UdpClient(clientEndpoints[1]);
        UdpClient[] peers = [peer0, peer1];
        UdpClient[] clients = [client0, client1];
        foreach (var client in clients)
            client.Connect(serverEndpoint);

        await using var log = new LogManager(true, directory);
        await using var server = new DnsServer(directory, directory, serverEndpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.DnssecValidation = false;
        server.ServeStale = true;
        server.ServeStaleMaxWaitTime = spec.GetProperty("stale_wait_ms").GetInt32();
        server.ClientTimeout = spec.GetProperty("client_timeout_ms").GetInt32();
        server.ForwarderTimeout = spec.GetProperty("forwarder_timeout_ms").GetInt32();
        server.ForwarderRetries = 1;
        server.CacheZoneManager.MinimumRecordTtl = 0;
        server.CacheZoneManager.ServeStaleTtl = spec.GetProperty("stale_window").GetUInt32();
        server.CacheZoneManager.ServeStaleAnswerTtl = spec.GetProperty("stale_answer_ttl").GetUInt32();
        server.CacheZoneManager.ServeStaleResetTtl = spec.GetProperty("stale_reset_ttl").GetUInt32();
        await server.StartAsync(true);

        var internalServerType = typeof(DnsServer).Assembly.GetType("DnsServerCore.Dns.Applications.InternalDnsServer", true)!;
        var internalServer = (IDnsServer)Activator.CreateInstance(internalServerType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public, null,
            [server, "multi-stale-views-capture", directory], CultureInfo.InvariantCulture)!;
        using var app = new App();
        string appConfig = JsonSerializer.Serialize(new {
            networkGroupMap = clientEndpoints.ToDictionary(client => $"{client.Address}/32", _ => "one"),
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
            BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(server.DnsApplicationManager, new IDnsAuthoritativeRequestHandler[] { routeObserver });

        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        object?[] prime = new object?[2];
        object?[] primeQueries = new object?[2];
        string?[] primeReplies = new string?[2];
        foreach ((int view, int rank) in order.Select((view, rank) => (view, rank)))
        {
            Task<UdpReceiveResult>[] pending = peers.Select(peer => peer.ReceiveAsync(timeout.Token).AsTask()).ToArray();
            Task<object> client = QueryAsync(view, checked((ushort)(firstId + rank * 3)));
            UdpReceiveResult[] observed = await Task.WhenAll(pending);
            primeQueries[view] = PeerQueries(observed);
            byte[] reply = await ReplyAsync(view, observed[view], $"192.0.2.{11 + view}",
                spec.GetProperty("prime_ttl").GetUInt32());
            primeReplies[view] = Convert.ToHexStringLower(reply);
            prime[view] = await client;
        }

        await Task.Delay(1300, timeout.Token);
        var outcomes = new List<object>();
        foreach ((int view, int rank) in order.Select((view, rank) => (view, rank)))
        {
            ushort staleId = checked((ushort)(firstId + rank * 3 + 1));
            Task<UdpReceiveResult>[] pending = peers.Select(peer => peer.ReceiveAsync(timeout.Token).AsTask()).ToArray();
            Task<object> client = QueryAsync(view, staleId);
            UdpReceiveResult[] observed = await Task.WhenAll(pending);
            object[] refreshQueries = PeerQueries(observed);
            bool staleBeforeRelease = await Task.WhenAny(client,
                Task.Delay(1200, timeout.Token)) == client;
            object? stale = staleBeforeRelease ? await client : null;
            byte[] reply = await ReplyAsync(view, observed[view], $"192.0.2.{21 + view}",
                spec.GetProperty("refresh_ttl").GetUInt32());
            stale ??= await client;
            await Task.Delay(100, timeout.Token);
            using var quiet = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            Task<UdpReceiveResult>[] extra = peers.Select(peer => peer.ReceiveAsync(quiet.Token).AsTask()).ToArray();
            object warm = await QueryAsync(view, checked((ushort)(staleId + 1)));
            await Task.Delay(50, timeout.Token);
            bool warmPeerQuery = extra.Any(task => task.IsCompletedSuccessfully);
            quiet.Cancel();
            outcomes.Add(new {
                client_index = view, prime = prime[view], prime_peer_queries = primeQueries[view],
                prime_peer_response_hex = primeReplies[view],
                refresh_peer_queries = refreshQueries, stale_before_release = staleBeforeRelease,
                stale, refresh_peer_response_hex = Convert.ToHexStringLower(reply),
                warm, warm_peer_query = warmPeerQuery,
            });
        }
        await server.StopAsync();
        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = CultureInfo.CurrentCulture.Name, assemblies,
            case_ids = spec.GetProperty("case_ids").EnumerateArray().Select(value => value.GetString()).ToArray(),
            trial = trial.GetProperty("id").GetString(), order, views = outcomes,
            routes = routeObserver.Traces.ToArray(),
        }));

        object[] PeerQueries(UdpReceiveResult[] packets) => packets.Select((packet, peer) => {
            var query = Read(packet.Buffer);
            if (query.IsResponse || !query.Question.Single().Equals(question))
                throw new InvalidDataException("Unexpected multi-stale view peer question");
            return (object)new { peer, source = packet.RemoteEndPoint.ToString(),
                query_id = query.Identifier, query_hex = Convert.ToHexStringLower(packet.Buffer) };
        }).ToArray();

        async Task<object> QueryAsync(int view, ushort id)
        {
            var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false, true,
                false, false, false, DnsResponseCode.NoError, [question], udpPayloadSize: 1232);
            byte[] sent = Wire(request);
            long start = Stopwatch.GetTimestamp();
            await clients[view].SendAsync(sent, timeout.Token);
            var packet = await clients[view].ReceiveAsync(timeout.Token);
            var response = Read(packet.Buffer);
            if (!packet.RemoteEndPoint.Equals(serverEndpoint) || !response.IsResponse ||
                response.Identifier != id || !response.Question.Single().Equals(question))
                throw new InvalidDataException("Uncorrelated multi-stale view client reply");
            return new {
                query_hex = Convert.ToHexStringLower(sent),
                response_hex = Convert.ToHexStringLower(packet.Buffer),
                elapsed_ms = (int)Stopwatch.GetElapsedTime(start).TotalMilliseconds,
                rcode = (int)response.RCODE,
                address = (response.Answer.SingleOrDefault(record => record.Type == DnsResourceRecordType.A)?.RDATA
                    as DnsARecordData)?.Address.ToString(),
                ttl = response.Answer.SingleOrDefault()?.TTL,
                ede = response.EDNS?.Options.Select(option => option.Data)
                    .OfType<EDnsExtendedDnsErrorOptionData>()
                    .Select(error => new { code = (int)error.InfoCode, text = error.ExtraText ?? "" }).ToArray() ?? [],
            };
        }

        async Task<byte[]> ReplyAsync(int peer, UdpReceiveResult received, string address, uint ttl)
        {
            var query = Read(received.Buffer);
            if (query.IsResponse || !query.Question.Single().Equals(question))
                throw new InvalidDataException("Unexpected multi-stale view peer query");
            var answer = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, ttl,
                new DnsARecordData(IPAddress.Parse(address)));
            var response = new DnsDatagram(query.Identifier, true, DnsOpcode.StandardQuery,
                false, false, true, true, false, false, DnsResponseCode.NoError,
                query.Question, [answer], udpPayloadSize: 1232);
            byte[] wire = Wire(response);
            await peers[peer].SendAsync(wire, received.RemoteEndPoint, timeout.Token);
            return wire;
        }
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
            throw new InvalidDataException("Unconsumed multi-stale view DNS packet bytes");
        return packet;
    }
}
