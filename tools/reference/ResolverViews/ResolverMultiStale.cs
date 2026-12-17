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

internal static class ResolverMultiStale
{
    public static async Task CaptureAsync(JsonElement spec, int index, string directory, object assemblies)
    {
        var trial = spec.GetProperty("trials")[index];
        bool failure = trial.TryGetProperty("failure_kind", out var failureKind);
        bool negative = trial.TryGetProperty("negative_kind", out var negativeKind);
        int refreshWinner = failure ? -1 : trial.GetProperty("refresh_winner").GetInt32();
        string name = spec.GetProperty("name").GetString()!;
        var serverEndpoint = IPEndPoint.Parse(spec.GetProperty("server").GetString()!);
        var clientEndpoint = IPEndPoint.Parse(spec.GetProperty("client").GetString()!);
        var peerEndpoints = spec.GetProperty("peers").EnumerateArray()
            .Select(value => IPEndPoint.Parse(value.GetString()!)).ToArray();
        if (peerEndpoints.Length != 2 || (failure && negative) ||
            (!failure && refreshWinner is < 0 or > 1) ||
            peerEndpoints[0].Equals(peerEndpoints[1]))
            throw new InvalidDataException("Invalid multi-target stale fixture");

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var client = new UdpClient(clientEndpoint);
        using var peer0 = new UdpClient(peerEndpoints[0]);
        using var peer1 = new UdpClient(peerEndpoints[1]);
        UdpClient[] peers = [peer0, peer1];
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
            [server, "multi-stale-capture", directory], CultureInfo.InvariantCulture)!;
        using var app = new App();
        string appConfig = JsonSerializer.Serialize(new {
            networkGroupMap = new Dictionary<string, string> { [$"{clientEndpoint.Address}/32"] = "one" },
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
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        Task<UdpReceiveResult>[] primePending = peers.Select(peer => peer.ReceiveAsync(timeout.Token).AsTask()).ToArray();
        Task<object> primeClient = QueryAsync(firstId);
        UdpReceiveResult[] primeQueries = await Task.WhenAll(primePending);
        var primePeerReply = await ReplyAsync(0, primeQueries[0], "192.0.2.11",
            spec.GetProperty("prime_ttl").GetUInt32());
        object prime = await primeClient;

        await Task.Delay(1300, timeout.Token);
        if (failure)
        {
            if (failureKind.GetString() != "both-servfail-early")
                throw new InvalidDataException("Unknown multi-stale failure schedule");
            Task<UdpReceiveResult>[] failedPending = peers.Select(peer => peer.ReceiveAsync(timeout.Token).AsTask()).ToArray();
            Task<object> failedClient = QueryAsync(checked((ushort)(firstId + 1)));
            UdpReceiveResult[] failedQueries = await Task.WhenAll(failedPending);
            byte[][] failedPeerReplies = await Task.WhenAll(failedQueries.Select((packet, peer) => FailAsync(peer, packet)));
            object failed = await failedClient;
            await Task.Delay(100, timeout.Token);
            using var quietFailure = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            Task<UdpReceiveResult>[] extraFailure = peers.Select(peer => peer.ReceiveAsync(quietFailure.Token).AsTask()).ToArray();
            object warmFailure = await QueryAsync(checked((ushort)(firstId + 2)));
            await Task.Delay(50, timeout.Token);
            bool warmPeerQueryFailure = extraFailure.Any(task => task.IsCompletedSuccessfully);
            quietFailure.Cancel();
            await server.StopAsync();
            Console.WriteLine(JsonSerializer.Serialize(new {
                process = Environment.ProcessId, runtime = Environment.Version.ToString(),
                culture = CultureInfo.CurrentCulture.Name, assemblies,
                case_ids = spec.GetProperty("case_ids").EnumerateArray().Select(value => value.GetString()).ToArray(),
                trial = trial.GetProperty("id").GetString(), failure_kind = failureKind.GetString(),
                prime_peer_queries = PeerQueries(primeQueries),
                failure_peer_queries = PeerQueries(failedQueries),
                prime_peer_response_hex = Convert.ToHexStringLower(primePeerReply),
                failure_peer_response_hex = failedPeerReplies.Select(Convert.ToHexStringLower).ToArray(),
                prime, failed, warm = warmFailure, warm_peer_query = warmPeerQueryFailure,
                routes = routeObserver.Traces.ToArray(),
            }));
            return;
        }
        Task<UdpReceiveResult>[] refreshPending = peers.Select(peer => peer.ReceiveAsync(timeout.Token).AsTask()).ToArray();
        Task<object> refreshClient = QueryAsync(checked((ushort)(firstId + 1)));
        UdpReceiveResult[] refreshQueries = await Task.WhenAll(refreshPending);
        bool staleBeforeRelease = await Task.WhenAny(refreshClient,
            Task.Delay(1200, timeout.Token)) == refreshClient;
        object? stale = staleBeforeRelease ? await refreshClient : null;
        byte[] refreshPeerReply;
        if (negative)
        {
            if (negativeKind.GetString() != "nxdomain-after-stale")
                throw new InvalidDataException("Unknown multi-stale negative schedule");
            refreshPeerReply = await NegativeAsync(refreshWinner, refreshQueries[refreshWinner],
                spec.GetProperty("negative_zone").GetString()!, spec.GetProperty("refresh_ttl").GetUInt32());
        }
        else
        {
            refreshPeerReply = await ReplyAsync(refreshWinner, refreshQueries[refreshWinner],
                refreshWinner == 0 ? "192.0.2.21" : "192.0.2.22",
                spec.GetProperty("refresh_ttl").GetUInt32());
        }
        object refresh = stale ?? await refreshClient;
        await Task.Delay(100, timeout.Token);
        using var quiet = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
        Task<UdpReceiveResult>[] extra = peers.Select(peer => peer.ReceiveAsync(quiet.Token).AsTask()).ToArray();
        object warm = await QueryAsync(checked((ushort)(firstId + 2)));
        await Task.Delay(50, timeout.Token);
        bool warmPeerQuery = extra.Any(task => task.IsCompletedSuccessfully);
        quiet.Cancel();
        await server.StopAsync();

        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = CultureInfo.CurrentCulture.Name, assemblies,
            case_ids = spec.GetProperty("case_ids").EnumerateArray().Select(value => value.GetString()).ToArray(),
            trial = trial.GetProperty("id").GetString(), refresh_winner = refreshWinner,
            prime_peer_queries = PeerQueries(primeQueries),
            refresh_peer_queries = PeerQueries(refreshQueries),
            prime_peer_response_hex = Convert.ToHexStringLower(primePeerReply),
            refresh_peer_response_hex = Convert.ToHexStringLower(refreshPeerReply),
            prime, stale_before_release = staleBeforeRelease, refresh, warm,
            warm_peer_query = warmPeerQuery,
            routes = routeObserver.Traces.ToArray(),
        }));

        object[] PeerQueries(UdpReceiveResult[] packets) => packets.Select((packet, peer) => {
            var query = Read(packet.Buffer);
            if (query.IsResponse || !query.Question.Single().Equals(question))
                throw new InvalidDataException("Unexpected multi-stale peer question");
            return (object)new { peer, source = packet.RemoteEndPoint.ToString(),
                query_id = query.Identifier, query_hex = Convert.ToHexStringLower(packet.Buffer) };
        }).ToArray();

        async Task<object> QueryAsync(ushort id)
        {
            var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false, true,
                false, false, false, DnsResponseCode.NoError, [question], udpPayloadSize: 1232);
            var sent = Wire(request);
            long start = Stopwatch.GetTimestamp();
            await client.SendAsync(sent, timeout.Token);
            var packet = await client.ReceiveAsync(timeout.Token);
            var response = Read(packet.Buffer);
            if (!packet.RemoteEndPoint.Equals(serverEndpoint) || !response.IsResponse ||
                response.Identifier != id || !response.Question.Single().Equals(question))
                throw new InvalidDataException("Uncorrelated multi-stale client reply");
            return new {
                query_hex = Convert.ToHexStringLower(sent),
                response_hex = Convert.ToHexStringLower(packet.Buffer),
                elapsed_ms = (int)Stopwatch.GetElapsedTime(start).TotalMilliseconds,
                rcode = (int)response.RCODE,
                address = (response.Answer.SingleOrDefault(record => record.Type == DnsResourceRecordType.A)?.RDATA
                    as DnsARecordData)?.Address.ToString(),
                ttl = response.Answer.SingleOrDefault()?.TTL,
                authority = response.Authority.Select(record => new {
                    type = (int)record.Type, ttl = record.TTL,
                    serial = (record.RDATA as DnsSOARecordData)?.Serial,
                }).ToArray(),
                ede = response.EDNS?.Options.Select(option => option.Data)
                    .OfType<EDnsExtendedDnsErrorOptionData>()
                    .Select(error => new { code = (int)error.InfoCode, text = error.ExtraText ?? "" }).ToArray() ?? [],
            };
        }

        async Task<byte[]> ReplyAsync(int peer, UdpReceiveResult received, string address, uint ttl)
        {
            var query = Read(received.Buffer);
            if (query.IsResponse || !query.Question.Single().Equals(question))
                throw new InvalidDataException("Unexpected multi-stale peer query");
            var answer = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, ttl,
                new DnsARecordData(IPAddress.Parse(address)));
            var response = new DnsDatagram(query.Identifier, true, DnsOpcode.StandardQuery,
                false, false, true, true, false, false, DnsResponseCode.NoError,
                query.Question, [answer], udpPayloadSize: 1232);
            byte[] wire = Wire(response);
            await peers[peer].SendAsync(wire, received.RemoteEndPoint, timeout.Token);
            return wire;
        }

        async Task<byte[]> FailAsync(int peer, UdpReceiveResult received)
        {
            var query = Read(received.Buffer);
            if (query.IsResponse || !query.Question.Single().Equals(question))
                throw new InvalidDataException("Unexpected multi-stale failure peer query");
            var response = new DnsDatagram(query.Identifier, true, DnsOpcode.StandardQuery,
                false, false, true, true, false, false, DnsResponseCode.ServerFailure,
                query.Question, [], udpPayloadSize: 1232);
            byte[] wire = Wire(response);
            await peers[peer].SendAsync(wire, received.RemoteEndPoint, timeout.Token);
            return wire;
        }

        async Task<byte[]> NegativeAsync(int peer, UdpReceiveResult received, string zone, uint ttl)
        {
            var query = Read(received.Buffer);
            if (query.IsResponse || !query.Question.Single().Equals(question))
                throw new InvalidDataException("Unexpected multi-stale negative peer query");
            var soa = new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, ttl,
                new DnsSOARecordData($"ns.{zone}", $"hostmaster.{zone}", 2, 60, 60, 600, ttl));
            var response = new DnsDatagram(query.Identifier, true, DnsOpcode.StandardQuery,
                false, false, true, true, false, false, DnsResponseCode.NxDomain,
                query.Question, [], [soa], udpPayloadSize: 1232);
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
            throw new InvalidDataException("Unconsumed multi-stale DNS packet bytes");
        return packet;
    }
}
