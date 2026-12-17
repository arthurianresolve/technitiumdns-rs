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

internal static class ResolverMultiStaleDisconnect
{
    public static async Task CaptureAsync(JsonElement spec, string directory, object assemblies, bool joined = false)
    {
        string name = spec.GetProperty("name").GetString()!;
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        var clientAddress = IPAddress.Parse(spec.GetProperty("client").GetString()!);
        var serverEndpoint = IPEndPoint.Parse(spec.GetProperty("server").GetString()!);
        var peerEndpoints = spec.GetProperty("peers").EnumerateArray()
            .Select(value => IPEndPoint.Parse(value.GetString()!)).ToArray();
        if (peerEndpoints.Length != 2 || peerEndpoints[0].Equals(peerEndpoints[1]) ||
            spec.GetProperty("disconnect_wait_ms").GetInt32() <= spec.GetProperty("client_timeout_ms").GetInt32() ||
            spec.GetProperty("disconnect_wait_ms").GetInt32() >= spec.GetProperty("forwarder_timeout_ms").GetInt32())
            throw new InvalidDataException("Invalid multi-stale disconnect fixture");

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var peer0 = new UdpClient(peerEndpoints[0]);
        using var peer1 = new UdpClient(peerEndpoints[1]);
        using var warmClient = new UdpClient(new IPEndPoint(clientAddress, 0));
        using var joinedClient = new UdpClient(new IPEndPoint(clientAddress, 0));
        UdpClient[] peers = [peer0, peer1];
        warmClient.Connect(serverEndpoint);
        joinedClient.Connect(serverEndpoint);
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
            [server, "multi-stale-disconnect-capture", directory], CultureInfo.InvariantCulture)!;
        using var app = new App();
        string appConfig = JsonSerializer.Serialize(new {
            networkGroupMap = new Dictionary<string, string> { [$"{clientAddress}/32"] = "one" },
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
        Task<UdpReceiveResult>[] primePending = peers.Select(peer => peer.ReceiveAsync(timeout.Token).AsTask()).ToArray();
        Task<object> primeClient = QueryAsync(firstId);
        UdpReceiveResult[] primeObserved = await Task.WhenAll(primePending);
        object[] primeQueries = PeerQueries(primeObserved);
        byte[] primeReply = await ReplyAsync(0, primeObserved[0], "192.0.2.11",
            spec.GetProperty("prime_ttl").GetUInt32());
        object prime = await primeClient;
        await Task.Delay(1300, timeout.Token);

        ushort refreshId = checked((ushort)(firstId + 1));
        var tcpQuery = new DnsDatagram(refreshId, false, DnsOpcode.StandardQuery,
            false, false, true, false, false, false, DnsResponseCode.NoError,
            [question], udpPayloadSize: 1232);
        byte[] queryBytes = Wire(tcpQuery);
        byte[] framed = new byte[queryBytes.Length + 2];
        framed[0] = checked((byte)(queryBytes.Length >> 8));
        framed[1] = checked((byte)queryBytes.Length);
        queryBytes.CopyTo(framed, 2);
        Task<UdpReceiveResult>[] refreshPending = peers.Select(peer => peer.ReceiveAsync(timeout.Token).AsTask()).ToArray();
        using (var tcpClient = new TcpClient(new IPEndPoint(clientAddress, 0)))
        {
            await tcpClient.ConnectAsync(serverEndpoint.Address, serverEndpoint.Port, timeout.Token);
            await tcpClient.GetStream().WriteAsync(framed, timeout.Token);
            UdpReceiveResult[] refreshObserved = await Task.WhenAll(refreshPending);
            object[] refreshQueries = PeerQueries(refreshObserved);
            if (joined)
            {
                using var quietJoined = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
                Task<UdpReceiveResult>[] extraJoined = peers.Select(peer => peer.ReceiveAsync(quietJoined.Token).AsTask()).ToArray();
                long joinedAt = Stopwatch.GetTimestamp();
                Task<object> joinedTask = QueryAsync(checked((ushort)(refreshId + 1)), joinedClient);
                await Task.Delay(spec.GetProperty("join_delay_ms").GetInt32(), timeout.Token);
                bool joinedPendingBeforeClose = !joinedTask.IsCompleted;
                bool responsePendingAtClose = !tcpClient.GetStream().DataAvailable;
                tcpClient.Client.Shutdown(SocketShutdown.Both);
                tcpClient.Close();
                await Task.Delay(spec.GetProperty("disconnect_observation_ms").GetInt32(), timeout.Token);
                int workerAfterClose = PendingWorkers();
                object joinedStale = await joinedTask;
                int joinedElapsedMs = (int)Stopwatch.GetElapsedTime(joinedAt).TotalMilliseconds;
                int workerAfterStale = PendingWorkers();
                bool extraPeerQuery = extraJoined.Any(task => task.IsCompletedSuccessfully);
                quietJoined.Cancel();

                byte[] joinedRefreshReply = await ReplyAsync(1, refreshObserved[1], "192.0.2.22",
                    spec.GetProperty("refresh_ttl").GetUInt32());
                await WaitUntilAsync(() => PendingWorkers() == 0);
                await Task.Delay(100, timeout.Token);
                using var quietWarm = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
                Task<UdpReceiveResult>[] extraWarm = peers.Select(peer => peer.ReceiveAsync(quietWarm.Token).AsTask()).ToArray();
                object joinedWarm = await QueryAsync(checked((ushort)(refreshId + 2)));
                await Task.Delay(spec.GetProperty("observation_ms").GetInt32(), timeout.Token);
                bool joinedWarmPeerQuery = extraWarm.Any(task => task.IsCompletedSuccessfully);
                quietWarm.Cancel();
                await server.StopAsync();
                Console.WriteLine(JsonSerializer.Serialize(new {
                    process = Environment.ProcessId, runtime = Environment.Version.ToString(),
                    culture = CultureInfo.CurrentCulture.Name, assemblies,
                    case_ids = spec.GetProperty("case_ids").EnumerateArray().Select(value => value.GetString()).ToArray(),
                    trial = spec.GetProperty("trials")[0].GetProperty("id").GetString(),
                    prime, prime_peer_queries = primeQueries,
                    prime_peer_response_hex = Convert.ToHexStringLower(primeReply),
                    tcp_query_hex = Convert.ToHexStringLower(framed),
                    refresh_peer_queries = refreshQueries,
                    joined_pending_before_close = joinedPendingBeforeClose,
                    response_pending_at_close = responsePendingAtClose,
                    worker_count_after_close = workerAfterClose,
                    joined_stale = joinedStale, joined_elapsed_ms = joinedElapsedMs,
                    worker_count_after_stale = workerAfterStale,
                    extra_peer_query_after_join = extraPeerQuery,
                    refresh_peer_response_hex = Convert.ToHexStringLower(joinedRefreshReply),
                    warm = joinedWarm, warm_peer_query = joinedWarmPeerQuery,
                    routes = routeObserver.Traces.ToArray(),
                }));
                return;
            }
            bool responsePendingAtDisconnect = !tcpClient.GetStream().DataAvailable;
            tcpClient.Client.Shutdown(SocketShutdown.Both);
            tcpClient.Close();
            long disconnectedAt = Stopwatch.GetTimestamp();
            await Task.Delay(spec.GetProperty("disconnect_wait_ms").GetInt32(), timeout.Token);
            int observedAfterMs = (int)Stopwatch.GetElapsedTime(disconnectedAt).TotalMilliseconds;
            int pendingWorkers = PendingWorkers();
            byte[] refreshReply = await ReplyAsync(1, refreshObserved[1], "192.0.2.22",
                spec.GetProperty("refresh_ttl").GetUInt32());
            await WaitUntilAsync(() => PendingWorkers() == 0);
            await Task.Delay(100, timeout.Token);
            using var quiet = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            Task<UdpReceiveResult>[] extra = peers.Select(peer => peer.ReceiveAsync(quiet.Token).AsTask()).ToArray();
            object warm = await QueryAsync(checked((ushort)(refreshId + 1)));
            await Task.Delay(spec.GetProperty("observation_ms").GetInt32(), timeout.Token);
            bool warmPeerQuery = extra.Any(task => task.IsCompletedSuccessfully);
            quiet.Cancel();
            await server.StopAsync();
            Console.WriteLine(JsonSerializer.Serialize(new {
                process = Environment.ProcessId, runtime = Environment.Version.ToString(),
                culture = CultureInfo.CurrentCulture.Name, assemblies,
                case_ids = spec.GetProperty("case_ids").EnumerateArray().Select(value => value.GetString()).ToArray(),
                trial = spec.GetProperty("trials")[0].GetProperty("id").GetString(),
                prime, prime_peer_queries = primeQueries,
                prime_peer_response_hex = Convert.ToHexStringLower(primeReply),
                tcp_query_hex = Convert.ToHexStringLower(framed),
                refresh_peer_queries = refreshQueries,
                response_pending_at_disconnect = responsePendingAtDisconnect,
                worker_observed_after_ms = observedAfterMs,
                worker_count_after_disconnect = pendingWorkers,
                refresh_peer_response_hex = Convert.ToHexStringLower(refreshReply),
                warm, warm_peer_query = warmPeerQuery,
                routes = routeObserver.Traces.ToArray(),
            }));
        }

        int PendingWorkers()
        {
            const BindingFlags privateInstance = BindingFlags.Instance | BindingFlags.NonPublic;
            var tasks = typeof(DnsServer).GetField("_resolverTasks", privateInstance)!.GetValue(server)!;
            return (int)tasks.GetType().GetProperty("Count")!.GetValue(tasks)!;
        }

        async Task WaitUntilAsync(Func<bool> ready)
        {
            while (!ready())
                await Task.Delay(10, timeout.Token);
        }

        object[] PeerQueries(UdpReceiveResult[] packets) => packets.Select((packet, peer) => {
            var request = Read(packet.Buffer);
            if (request.IsResponse || !request.Question.Single().Equals(question))
                throw new InvalidDataException("Unexpected multi-stale disconnect peer query");
            return (object)new { peer, source = packet.RemoteEndPoint.ToString(),
                query_id = request.Identifier, query_hex = Convert.ToHexStringLower(packet.Buffer) };
        }).ToArray();

        async Task<object> QueryAsync(ushort id, UdpClient? client = null)
        {
            client ??= warmClient;
            var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery,
                false, false, true, false, false, false, DnsResponseCode.NoError,
                [question], udpPayloadSize: 1232);
            byte[] sent = Wire(request);
            await client.SendAsync(sent, timeout.Token);
            var packet = await client.ReceiveAsync(timeout.Token);
            var response = Read(packet.Buffer);
            if (!packet.RemoteEndPoint.Equals(serverEndpoint) || !response.IsResponse ||
                response.Identifier != id || !response.Question.Single().Equals(question))
                throw new InvalidDataException("Uncorrelated multi-stale disconnect client reply");
            return new {
                query_hex = Convert.ToHexStringLower(sent),
                response_hex = Convert.ToHexStringLower(packet.Buffer),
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
            var request = Read(received.Buffer);
            if (request.IsResponse || !request.Question.Single().Equals(question))
                throw new InvalidDataException("Unexpected multi-stale disconnect peer request");
            var answer = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, ttl,
                new DnsARecordData(IPAddress.Parse(address)));
            var response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery,
                false, false, true, true, false, false, DnsResponseCode.NoError,
                request.Question, [answer], udpPayloadSize: 1232);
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
            throw new InvalidDataException("Unconsumed multi-stale disconnect DNS packet bytes");
        return packet;
    }
}
