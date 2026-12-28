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

internal static class ResolverMultiTargetSharing
{
    /// <summary>
    /// Captures the pinned server's shared-work behavior for two controlled UDP clients.
    /// </summary>
    /// <param name="spec">The source-bound trial and isolated loopback endpoints.</param>
    /// <param name="trialIndex">The trial to run from the input document.</param>
    /// <param name="directory">The disposable server configuration and log directory.</param>
    /// <param name="assemblies">The loaded reference assembly identities and digests.</param>
    /// <remarks>
    /// The first client is left waiting on both peers while the second joins. The first
    /// deadline and controlled peer release make worker sharing and reply ownership observable.
    /// </remarks>
    public static async Task CaptureAsync(JsonElement spec, int trialIndex, string directory, object assemblies)
    {
        var trial = spec.GetProperty("trials")[trialIndex];
        string name = spec.GetProperty("name").GetString()!;
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        ushort limit = spec.GetProperty("udp_limit").GetUInt16();
        var serverEndpoint = IPEndPoint.Parse(spec.GetProperty("server").GetString()!);
        var clientEndpoints = trial.GetProperty("clients").EnumerateArray()
            .Select(value => IPEndPoint.Parse(value.GetString()!)).ToArray();
        ushort[] clientPayloads = trial.TryGetProperty("client_payloads", out var payloads)
            ? payloads.EnumerateArray().Select(value => value.GetUInt16()).ToArray()
            : [limit, limit];
        EDnsOption[][] clientOptions = trial.TryGetProperty("client_unknown_options", out var optionSets)
            ? optionSets.EnumerateArray().Select(set => set.EnumerateArray().Select(option =>
                new EDnsOption((EDnsOptionCode)option.GetProperty("code").GetUInt16(),
                    new EDnsUnknownOptionData(Convert.FromHexString(option.GetProperty("data_hex").GetString()!))))
                .ToArray()).ToArray()
            : [[], []];
        int? warmClientIndex = trial.GetProperty("warm_client_index").ValueKind == JsonValueKind.Null
            ? null : trial.GetProperty("warm_client_index").GetInt32();
        var peerEndpoints = spec.GetProperty("peers").EnumerateArray()
            .Select(value => IPEndPoint.Parse(value.GetString()!)).ToArray();
        if (clientEndpoints.Length != 2 || clientPayloads.Length != 2 || clientOptions.Length != 2 || peerEndpoints.Length != 2 || warmClientIndex is < 0 or > 1 ||
            peerEndpoints[0].Equals(peerEndpoints[1]))
            throw new InvalidDataException("Multi-target sharing fixture requires two distinct clients and peers");

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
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
        server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        server.ForwarderRetries = 1;
        server.ForwarderTimeout = spec.GetProperty("forwarder_timeout_ms").GetInt32();
        server.ClientTimeout = spec.GetProperty("client_timeout_ms").GetInt32();
        server.UdpPayloadSize = limit;
        await server.StartAsync(true);

        var internalServerType = typeof(DnsServer).Assembly.GetType("DnsServerCore.Dns.Applications.InternalDnsServer", true)!;
        var internalServer = (IDnsServer)Activator.CreateInstance(internalServerType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public, null,
            [server, "multi-sharing-capture", directory], CultureInfo.InvariantCulture)!;
        using var app = new App();
        string appConfig = JsonSerializer.Serialize(new {
            networkGroupMap = clientEndpoints.Select(client => $"{client.Address}/32")
                .Distinct().ToDictionary(address => address, _ => "one"),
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
        Task<Exchange> first = QueryAsync(client0, 0, firstId, clientPayloads[0]);
        Task<UdpReceiveResult>[] held = peers.Select(peer => peer.ReceiveAsync(timeout.Token).AsTask()).ToArray();
        await Task.WhenAll(held);
        var peerQueries = new List<UdpReceiveResult>[] { [held[0].Result], [held[1].Result] };
        foreach (var query in peerQueries.SelectMany(items => items))
        {
            var packet = Read(query.Buffer);
            if (packet.IsResponse || !packet.Question.Single().Equals(question))
                throw new InvalidDataException("Unexpected original multi-target sharing peer query");
        }
        if (first.IsCompleted)
            throw new InvalidDataException("First multi-target caller completed before joining client");

        await Task.Delay(spec.GetProperty("join_delay_ms").GetInt32(), timeout.Token);
        Task<Exchange> second = QueryAsync(client1, 1, checked((ushort)(firstId + 1)), clientPayloads[1]);
        Exchange expired = await first;
        bool secondPending = !second.IsCompleted;
        int pendingWorkers = PendingWorkers();
        int quietMs = spec.GetProperty("quiet_ms").GetInt32();
        for (int index = 0; index < peers.Length; index++)
            await CollectForAsync(peers[index], peerQueries[index], quietMs);
        int[] beforeRelease = peerQueries.Select(items => items.Count).ToArray();

        var peerReplies = new List<object>();
        foreach (var query in peerQueries[1])
        {
            var original = Read(query.Buffer);
            var answer = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN,
                spec.GetProperty("ttl").GetUInt32(),
                new DnsARecordData(IPAddress.Parse(spec.GetProperty("address").GetString()!)));
            var reply = new DnsDatagram(original.Identifier, true, DnsOpcode.StandardQuery,
                false, false, original.RecursionDesired, true, false, false,
                DnsResponseCode.NoError, original.Question, [answer], udpPayloadSize: limit);
            byte[] wire = Wire(reply);
            await peers[1].SendAsync(wire, query.RemoteEndPoint, timeout.Token);
            peerReplies.Add(new { query_id = original.Identifier, response_hex = Hex(wire) });
        }
        Exchange survived = await second;
        Exchange? warm = null;
        int[]? afterRelease = null;
        if (warmClientIndex.HasValue)
        {
            warm = await QueryAsync(clients[warmClientIndex.Value], warmClientIndex.Value, checked((ushort)(firstId + 2)),
                clientPayloads[warmClientIndex.Value]);
            afterRelease = new int[2];
            for (int index = 0; index < peers.Length; index++)
            {
                var extras = new List<UdpReceiveResult>();
                await CollectForAsync(peers[index], extras, quietMs);
                afterRelease[index] = extras.Count;
            }
        }
        await server.StopAsync();

        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = CultureInfo.CurrentCulture.Name, assemblies,
            case_id = spec.GetProperty("case_id").GetString(),
            route_case_id = spec.GetProperty("route_case_id").GetString(),
            scenario = trial.GetProperty("scenario").GetString(),
            warm_client_index = warmClientIndex,
            first = expired, second = survived, warm,
            second_pending_at_first_reply = secondPending,
            pending_workers_at_first_reply = pendingWorkers,
            peer_queries = peerQueries.Select((items, index) => items.Select(query => new {
                peer = peerEndpoints[index].ToString(), source = query.RemoteEndPoint.ToString(),
                query_id = Read(query.Buffer).Identifier, query_hex = Hex(query.Buffer),
            }).ToArray()).ToArray(),
            peer_replies = peerReplies,
            peer_requests_before_release = beforeRelease,
            peer_requests_after_release = afterRelease,
            routes = routeObserver.Traces.ToArray(),
        }));

        int PendingWorkers()
        {
            const BindingFlags privateInstance = BindingFlags.Instance | BindingFlags.NonPublic;
            var tasks = typeof(DnsServer).GetField("_resolverTasks", privateInstance)!.GetValue(server)!;
            return (int)tasks.GetType().GetProperty("Count")!.GetValue(tasks)!;
        }

        async Task<Exchange> QueryAsync(UdpClient client, int clientIndex, ushort identifier, ushort payloadSize)
        {
            var callerQuestion = spec.TryGetProperty("question_names", out var names)
                ? new DnsQuestionRecord(names[identifier - firstId].GetString()!, DnsResourceRecordType.A, DnsClass.IN)
                : question;
            var request = new DnsDatagram(identifier, false, DnsOpcode.StandardQuery,
                false, false, true, false, false, false, DnsResponseCode.NoError, [callerQuestion],
                udpPayloadSize: payloadSize, options: clientOptions[clientIndex].Length == 0 ? null : clientOptions[clientIndex]);
            byte[] sent = Wire(request);
            long start = Stopwatch.GetTimestamp();
            await client.SendAsync(sent, timeout.Token);
            var received = await client.ReceiveAsync(timeout.Token);
            var reply = Read(received.Buffer);
            if (!received.RemoteEndPoint.Equals(serverEndpoint) || !reply.IsResponse ||
                reply.Identifier != identifier || !reply.Question.Single().Equals(question))
                throw new InvalidDataException("Uncorrelated multi-target sharing client reply");
            return new Exchange(Hex(sent), Hex(received.Buffer),
                (int)Stopwatch.GetElapsedTime(start).TotalMilliseconds);
        }

        async Task CollectForAsync(UdpClient peer, List<UdpReceiveResult> observed, int durationMs)
        {
            using var quiet = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            quiet.CancelAfter(durationMs);
            try
            {
                while (true)
                    observed.Add(await peer.ReceiveAsync(quiet.Token));
            }
            catch (OperationCanceledException) when (!timeout.IsCancellationRequested && quiet.IsCancellationRequested)
            {
            }
        }
    }

    private static string Hex(byte[] data) => Convert.ToHexStringLower(data);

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
            throw new InvalidDataException("Unconsumed multi-target sharing packet bytes");
        return packet;
    }

    private sealed record Exchange(string query_hex, string response_hex, int elapsed_ms);
}
