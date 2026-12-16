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
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverViewAdmission
{
    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies)
    {
        string suffix = spec.GetProperty("suffix").GetString()!;
        string prefix = spec.GetProperty("worker_prefix").GetString()!;
        var clients = spec.GetProperty("clients").EnumerateArray()
            .Select(value => IPAddress.Parse(value.GetString()!)).ToArray();
        var peers = spec.GetProperty("peers").EnumerateArray()
            .Select(value => IPEndPoint.Parse(value.GetString()!)).ToArray();
        var addresses = spec.GetProperty("addresses").EnumerateArray()
            .Select(value => IPAddress.Parse(value.GetString()!)).ToArray();
        if (clients.Length != 2 || peers.Length != 2 || addresses.Length != 2 ||
            clients[0].Equals(clients[1]) || peers[0].Equals(peers[1]))
            throw new InvalidDataException("Admission fixture needs two distinct views and peers");
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        ushort limit = spec.GetProperty("udp_limit").GetUInt16();
        uint ttl = spec.GetProperty("ttl").GetUInt32();
        int queueSize = spec.GetProperty("queue_size").GetInt32();
        int observationMs = spec.GetProperty("observation_ms").GetInt32();
        int activeView = spec.GetProperty("active_view").GetInt32();
        if (activeView is not (0 or 1))
            throw new InvalidDataException("Admission active view must be one of the two pinned views");
        int excludedView = 1 - activeView;
        var endpoint = IPEndPoint.Parse(spec.GetProperty("server").GetString()!);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using var peer0 = new UdpClient(peers[0]);
        using var peer1 = new UdpClient(peers[1]);
        using var client0 = Client(clients[0]);
        using var client1 = Client(clients[1]);
        UdpClient[] peerSockets = [peer0, peer1];
        UdpClient[] clientSockets = [client0, client1];
        UdpClient activePeer = peerSockets[activeView];
        UdpClient excludedPeer = peerSockets[excludedView];
        UdpClient activeClient = clientSockets[activeView];
        UdpClient excludedClient = clientSockets[excludedView];

        await using var log = new LogManager(true, config);
        await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        server.ClientTimeout = spec.GetProperty("client_timeout_ms").GetInt32();
        server.ForwarderTimeout = spec.GetProperty("forwarder_timeout_ms").GetInt32();
        server.ForwarderRetries = 1;
        server.UdpPayloadSize = limit;
        if (Environment.ProcessorCount != 1)
            throw new InvalidDataException("View admission requires one affinity-limited processor");
        server.MaxConcurrentResolutionsPerCore = 1;
        if (TaskPoolProperty("MaximumConcurrencyLevel") != 1 || TaskPoolProperty("QueueSize") != queueSize)
            throw new InvalidDataException("Original view admission pool did not have one worker and the pinned queue");
        await server.StartAsync(true);

        var internalServerType = typeof(DnsServer).Assembly.GetType("DnsServerCore.Dns.Applications.InternalDnsServer", true)!;
        var internalServer = (IDnsServer)Activator.CreateInstance(internalServerType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public, null,
            [server, "view-admission", config], CultureInfo.InvariantCulture)!;
        using var app = new App();
        string appConfig = JsonSerializer.Serialize(new {
            networkGroupMap = new Dictionary<string, string> {
                [$"{clients[0]}/32"] = "first", [$"{clients[1]}/32"] = "second",
            },
            forwarders = peers.Select((peer, index) => new {
                name = $"peer{index}", forwarderProtocol = "Udp",
                forwarderAddresses = new[] { peer.ToString() }, dnssecValidation = false,
            }).ToArray(),
            groups = new[] { 0, 1 }.Select(index => new {
                name = index == 0 ? "first" : "second",
                forwardings = new[] { new { domains = new[] { suffix }, forwarders = new[] { $"peer{index}" } } },
            }).ToArray(),
        });
        await app.InitializeAsync(internalServer, appConfig);
        var routes = new RouteObserver(app);
        typeof(DnsApplicationManager).GetField("_dnsAuthoritativeRequestHandlers", BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(server.DnsApplicationManager, new IDnsAuthoritativeRequestHandler[] { routes });
        if (server.DnsApplicationManager.DnsAuthoritativeRequestHandlers.Count != 1)
            throw new InvalidDataException("Original server did not register the view admission observer");

        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = CultureInfo.CurrentCulture.Name, assemblies,
            processors = Environment.ProcessorCount, concurrency = 1, queue_size = queueSize,
            observation_ms = observationMs,
        }));

        string heldName = WorkName(0);
        await SendAsync(activeClient, heldName, firstId);
        var heldPeer = await activePeer.ReceiveAsync(timeout.Token);
        ValidatePeer(heldPeer, heldName);
        long queueStarted = Stopwatch.GetTimestamp();
        for (int index = 1; index <= queueSize; index++)
            await SendAsync(activeClient, WorkName(index), checked((ushort)(firstId + index)));
        int queueWaitMs = spec.GetProperty("queue_wait_ms").GetInt32();
        await WaitUntilAsync(() => PendingWorkers() == queueSize + 1 && QueueOccupancy() == queueSize,
            queueWaitMs);
        int queueFillMs = (int)Stopwatch.GetElapsedTime(queueStarted).TotalMilliseconds;
        if (queueFillMs >= queueWaitMs)
            throw new InvalidDataException("View admission queue filled after its deadline");
        int tasksAtCapacity = PendingWorkers();
        int queueAtCapacity = QueueOccupancy();

        byte[] cancelQuery = Wire(Request(heldName, checked((ushort)(firstId + queueSize + 3))));
        byte[] cancelFrame = new byte[cancelQuery.Length + 2];
        cancelFrame[0] = checked((byte)(cancelQuery.Length >> 8));
        cancelFrame[1] = checked((byte)cancelQuery.Length);
        cancelQuery.CopyTo(cancelFrame, 2);
        using var cancelClient = new TcpClient(new IPEndPoint(clients[activeView], 0));
        long cancelStarted = Stopwatch.GetTimestamp();
        await cancelClient.ConnectAsync(endpoint.Address, endpoint.Port, timeout.Token);
        await cancelClient.GetStream().WriteAsync(cancelFrame, timeout.Token);
        await WaitUntilAsync(() => routes.Traces.Count == queueSize + 2, queueWaitMs);
        bool cancelHadNoReply = !cancelClient.GetStream().DataAvailable;
        string cancelSource = ((IPEndPoint)cancelClient.Client.LocalEndPoint!).Address.ToString();
        cancelClient.Client.Shutdown(SocketShutdown.Both);
        cancelClient.Close();
        int cancelClosedAfterMs = (int)Stopwatch.GetElapsedTime(cancelStarted).TotalMilliseconds;
        int cancelWaitMs = spec.GetProperty("cancel_wait_ms").GetInt32();
        if (!cancelHadNoReply || cancelClosedAfterMs >= server.ClientTimeout ||
            cancelWaitMs <= server.ClientTimeout)
            throw new InvalidDataException("Same-view caller was not disconnected before its deadline");
        await Task.Delay(cancelWaitMs, timeout.Token);
        int cancelObservedAfterMs = (int)Stopwatch.GetElapsedTime(cancelStarted).TotalMilliseconds;
        int tasksAfterCancel = PendingWorkers();
        int queueAfterCancel = QueueOccupancy();
        await AssertNoPeerRequestAsync(peer0);
        await AssertNoPeerRequestAsync(peer1);

        byte[] overflowQuery = Wire(Request(heldName, checked((ushort)(firstId + queueSize + 1))));
        await excludedClient.SendAsync(overflowQuery, timeout.Token);
        int dropWindowMs = spec.GetProperty("drop_observation_ms").GetInt32();
        long dropStarted = Stopwatch.GetTimestamp();
        bool noReply = await NoReplyAsync(excludedClient, dropWindowMs);
        int dropObservedMs = (int)Stopwatch.GetElapsedTime(dropStarted).TotalMilliseconds;
        int tasksBeforeRelease = PendingWorkers();
        int queueBeforeRelease = QueueOccupancy();
        await AssertNoPeerRequestAsync(peer0);
        await AssertNoPeerRequestAsync(peer1);

        await RespondAsync(activePeer, heldPeer, heldName, addresses[activeView]);
        var drained = new List<object>();
        for (int index = 1; index <= queueSize; index++)
        {
            var request = await activePeer.ReceiveAsync(timeout.Token);
            string name = Read(request.Buffer).Question.Single().Name;
            ValidatePeer(request, name);
            drained.Add(PeerRecord(request, peers[activeView]));
            await RespondAsync(activePeer, request, name, addresses[activeView]);
        }
        await WaitUntilAsync(() => PendingWorkers() == 0 && QueueOccupancy() == 0, 3000);
        int tasksAfterDrain = PendingWorkers();
        int queueAfterDrain = QueueOccupancy();

        var retry = QueryAsync(excludedClient, heldName, checked((ushort)(firstId + queueSize + 2)));
        var retryPeer = await excludedPeer.ReceiveAsync(timeout.Token);
        ValidatePeer(retryPeer, heldName);
        await RespondAsync(excludedPeer, retryPeer, heldName, addresses[excludedView]);
        var retryReply = await retry;
        await AssertNoPeerRequestAsync(peer0);
        await AssertNoPeerRequestAsync(peer1);
        await server.StopAsync();
        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");
        Console.WriteLine(JsonSerializer.Serialize(new {
            @case = spec.GetProperty("case").GetString(),
            cancel_case = spec.GetProperty("cancel_case").GetString(),
            scenario = spec.GetProperty("scenario").GetString(),
            active_view = activeView, excluded_view = excludedView,
            held_peer = PeerRecord(heldPeer, peers[activeView]), drained_peer = drained,
            retry_peer = PeerRecord(retryPeer, peers[excludedView]), retry = retryReply,
            routes = routes.Traces.ToArray(),
            tasks_at_capacity = tasksAtCapacity, queue_at_capacity = queueAtCapacity,
            tasks_after_cancel = tasksAfterCancel, queue_after_cancel = queueAfterCancel,
            tasks_before_release = tasksBeforeRelease, queue_before_release = queueBeforeRelease,
            tasks_after_drain = tasksAfterDrain, queue_after_drain = queueAfterDrain,
            queue_fill_ms = queueFillMs, overflow_observed_ms = dropObservedMs,
            overflow_had_no_reply = noReply,
            overflow_source = ((IPEndPoint)excludedClient.Client.LocalEndPoint!).Address.ToString(),
            overflow_query_hex = Hex(overflowQuery),
            cancel_source = cancelSource, cancel_query_hex = Hex(cancelQuery),
            cancel_frame_hex = Hex(cancelFrame), cancel_had_no_reply = cancelHadNoReply,
            cancel_closed_after_ms = cancelClosedAfterMs,
            cancel_observed_after_ms = cancelObservedAfterMs,
            quiet_peer0_after_cancel = 0, quiet_peer1_after_cancel = 0,
            quiet_peer0_at_capacity = 0, quiet_peer1_at_capacity = 0,
            quiet_peer0_after_retry = 0, quiet_peer1_after_retry = 0,
        }));

        string WorkName(int index) => $"{prefix}{index}.{suffix}";

        UdpClient Client(IPAddress address)
        {
            var client = new UdpClient(new IPEndPoint(address, 0));
            client.Connect(endpoint);
            return client;
        }

        int TaskPoolProperty(string name)
        {
            const BindingFlags privateInstance = BindingFlags.Instance | BindingFlags.NonPublic;
            var pool = typeof(DnsServer).GetField("_resolverTaskPool", privateInstance)!.GetValue(server)!;
            return (int)pool.GetType().GetProperty(name)!.GetValue(pool)!;
        }

        int PendingWorkers()
        {
            const BindingFlags privateInstance = BindingFlags.Instance | BindingFlags.NonPublic;
            var tasks = typeof(DnsServer).GetField("_resolverTasks", privateInstance)!.GetValue(server)!;
            return (int)tasks.GetType().GetProperty("Count")!.GetValue(tasks)!;
        }

        int QueueOccupancy()
        {
            const BindingFlags privateInstance = BindingFlags.Instance | BindingFlags.NonPublic;
            var pool = typeof(DnsServer).GetField("_resolverTaskPool", privateInstance)!.GetValue(server)!;
            var channel = pool.GetType().GetField("_channel", privateInstance)!.GetValue(pool)!;
            var reader = channel.GetType().GetProperty("Reader")!.GetValue(channel)!;
            return (int)reader.GetType().GetProperty("Count")!.GetValue(reader)!;
        }

        DnsDatagram Request(string name, ushort id) => new(id, false, DnsOpcode.StandardQuery,
            false, false, true, false, false, false, DnsResponseCode.NoError,
            [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: limit);

        async Task SendAsync(UdpClient client, string name, ushort id) =>
            await client.SendAsync(Wire(Request(name, id)), timeout.Token);

        async Task<Exchange> QueryAsync(UdpClient client, string name, ushort id)
        {
            byte[] sent = Wire(Request(name, id));
            long start = Stopwatch.GetTimestamp();
            await client.SendAsync(sent, timeout.Token);
            var received = await client.ReceiveAsync(timeout.Token);
            var response = Read(received.Buffer);
            if (!received.RemoteEndPoint.Equals(endpoint) || !response.IsResponse ||
                response.Identifier != id || !response.Question.Single().Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Uncorrelated cross-view admission retry");
            return new Exchange(Hex(sent), Hex(received.Buffer),
                (int)Stopwatch.GetElapsedTime(start).TotalMilliseconds);
        }

        void ValidatePeer(UdpReceiveResult packet, string expectedName)
        {
            var query = Read(packet.Buffer);
            if (!packet.RemoteEndPoint.Address.Equals(IPAddress.Loopback) || query.IsResponse ||
                !query.RecursionDesired || query.CheckingDisabled || query.DnssecOk ||
                query.GetEDnsClientSubnetOption(noShadow: true) is not null ||
                query.Question.Count != 1 || query.Question[0].Type != DnsResourceRecordType.A ||
                !query.Question[0].Name.Equals(expectedName, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Unexpected cross-view admission peer request");
        }

        async Task RespondAsync(UdpClient peer, UdpReceiveResult packet, string name, IPAddress address)
        {
            ValidatePeer(packet, name);
            var query = Read(packet.Buffer);
            var record = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN,
                ttl, new DnsARecordData(address));
            var response = new DnsDatagram(query.Identifier, true, DnsOpcode.StandardQuery,
                false, false, true, true, false, false, DnsResponseCode.NoError,
                query.Question, [record], udpPayloadSize: limit);
            await peer.SendAsync(Wire(response), packet.RemoteEndPoint, timeout.Token);
        }

        object PeerRecord(UdpReceiveResult packet, IPEndPoint peer) => new {
            peer = peer.ToString(), source = packet.RemoteEndPoint.Address.ToString(),
            name = Read(packet.Buffer).Question.Single().Name, query_hex = Hex(packet.Buffer),
        };

        async Task<bool> NoReplyAsync(UdpClient client, int windowMs)
        {
            using var quiet = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            quiet.CancelAfter(windowMs);
            try
            {
                await client.ReceiveAsync(quiet.Token);
                return false;
            }
            catch (OperationCanceledException) when (!timeout.IsCancellationRequested && quiet.IsCancellationRequested)
            {
                return true;
            }
        }

        async Task AssertNoPeerRequestAsync(UdpClient peer)
        {
            using var quiet = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            quiet.CancelAfter(observationMs);
            try
            {
                await peer.ReceiveAsync(quiet.Token);
                throw new InvalidDataException("Unexpected cross-view admission peer request in the quiet window");
            }
            catch (OperationCanceledException) when (!timeout.IsCancellationRequested && quiet.IsCancellationRequested)
            {
            }
        }

        async Task WaitUntilAsync(Func<bool> ready, int windowMs)
        {
            long start = Stopwatch.GetTimestamp();
            while (!ready())
            {
                if (Stopwatch.GetElapsedTime(start).TotalMilliseconds > windowMs)
                    throw new InvalidDataException("Cross-view admission did not reach the expected capacity state");
                await Task.Delay(5, timeout.Token);
            }
        }
    }

    private static string Hex(byte[] data) => Convert.ToHexStringLower(data);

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
            throw new InvalidDataException("Unconsumed cross-view admission packet bytes");
        return packet;
    }

    private sealed record Exchange(string query_hex, string response_hex, int elapsed_ms);
}
