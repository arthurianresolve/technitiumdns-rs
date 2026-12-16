using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverAdmission
{
    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies)
    {
        string suffix = spec.GetProperty("suffix").GetString()!;
        string warmName = spec.GetProperty("warm_name").GetString()!;
        string localName = spec.GetProperty("local_name").GetString()!;
        string prefix = spec.GetProperty("worker_prefix").GetString()!;
        var answer = IPAddress.Parse(spec.GetProperty("answer").GetString()!);
        var warmAnswer = IPAddress.Parse(spec.GetProperty("warm_answer").GetString()!);
        var localAnswer = IPAddress.Parse(spec.GetProperty("local_answer").GetString()!);
        uint ttl = spec.GetProperty("ttl").GetUInt32();
        ushort limit = spec.GetProperty("udp_limit").GetUInt16();
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        int queueSize = spec.GetProperty("queue_size").GetInt32();
        int observationMs = spec.GetProperty("observation_ms").GetInt32();
        var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using var upstream = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.12"), 8854));
        using var primeClient = Client();
        using var heldClient = Client();
        using var queueClient = Client();
        using var warmClient = Client();
        using var localClient = Client();
        using var duplicateClient = Client();
        using var overflowClient = Client();

        await using var log = new LogManager(true, config);
        await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.DnssecValidation = server.ServeStale = false;
        server.ClientTimeout = spec.GetProperty("client_timeout_ms").GetInt32();
        server.ForwarderTimeout = spec.GetProperty("forwarder_timeout_ms").GetInt32();
        server.ForwarderRetries = 1;
        server.UdpPayloadSize = limit;
        server.Forwarders = [new NameServerAddress((IPEndPoint)upstream.Client.LocalEndPoint!)];
        if (server.AuthZoneManager.CreatePrimaryZone("fixture.example") is null)
            throw new InvalidDataException("Admission local authority could not be created");
        server.AuthZoneManager.SetRecord("fixture.example", new DnsResourceRecord(localName,
            DnsResourceRecordType.A, DnsClass.IN, ttl, new DnsARecordData(localAnswer)));
        if (Environment.ProcessorCount != 1)
            throw new InvalidDataException("Admission reference requires one affinity-limited processor");
        server.MaxConcurrentResolutionsPerCore = 1;
        if (TaskPoolProperty("MaximumConcurrencyLevel") != 1 || TaskPoolProperty("QueueSize") != queueSize)
            throw new InvalidDataException("Original resolver task pool did not have one worker and the pinned queue");
        await server.StartAsync(true);

        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = System.Globalization.CultureInfo.CurrentCulture.Name, assemblies,
            processors = Environment.ProcessorCount, concurrency = 1, queue_size = queueSize,
            observation_ms = observationMs,
        }));

        var prime = QueryAsync(primeClient, warmName, firstId);
        var primePeer = await upstream.ReceiveAsync(timeout.Token);
        await RespondAsync(primePeer, warmName, warmAnswer);
        var primeReply = await prime;
        string heldName = WorkName(0);
        await SendAsync(heldClient, heldName, checked((ushort)(firstId + 1)));
        var heldPeer = await upstream.ReceiveAsync(timeout.Token);
        ValidatePeer(heldPeer, heldName);

        long queueStarted = Stopwatch.GetTimestamp();
        for (int index = 1; index <= queueSize; index++)
            await SendAsync(queueClient, WorkName(index), checked((ushort)(firstId + index + 1)));
        int queueWaitMs = spec.GetProperty("queue_wait_ms").GetInt32();
        await WaitUntilAsync(() => PendingWorkers() == queueSize + 1 && QueueOccupancy() == queueSize,
            queueWaitMs);
        int queueFillMs = (int)Stopwatch.GetElapsedTime(queueStarted).TotalMilliseconds;
        if (queueFillMs >= queueWaitMs)
            throw new InvalidDataException("Admission queue filled after its observation deadline");
        int tasksAtCapacity = PendingWorkers();
        int queueAtCapacity = QueueOccupancy();

        var warmAtCapacity = await QueryAsync(warmClient, warmName, checked((ushort)(firstId + queueSize + 2)));
        int tasksBeforeLocal = PendingWorkers();
        int queueBeforeLocal = QueueOccupancy();
        var localAtCapacity = await QueryAsync(localClient, localName, checked((ushort)(firstId + queueSize + 6)));
        int tasksAfterLocal = PendingWorkers();
        int queueAfterLocal = QueueOccupancy();
        var tcpDuplicate = TcpQueryAsync(heldName, checked((ushort)(firstId + queueSize + 7)));
        var duplicate = QueryAsync(duplicateClient, heldName, checked((ushort)(firstId + queueSize + 3)));
        await SendAsync(overflowClient, WorkName(queueSize + 1), checked((ushort)(firstId + queueSize + 4)));
        int dropObservationMs = spec.GetProperty("drop_observation_ms").GetInt32();
        long dropStarted = Stopwatch.GetTimestamp();
        bool overflowHadNoReply = await NoReplyAsync(overflowClient, dropObservationMs);
        int dropObservedMs = (int)Stopwatch.GetElapsedTime(dropStarted).TotalMilliseconds;
        if (overflowHadNoReply && dropObservedMs < dropObservationMs - 20)
            throw new InvalidDataException("Overflow response window ended early");
        var duplicateReply = await duplicate;
        var tcpDuplicateReply = await tcpDuplicate;
        int tasksBeforeRelease = PendingWorkers();
        int queueBeforeRelease = QueueOccupancy();
        await AssertNoPeerRequestAsync();

        await RespondAsync(heldPeer, heldName, answer);
        var drainedPeer = new List<object>();
        for (int index = 1; index <= queueSize; index++)
        {
            var request = await upstream.ReceiveAsync(timeout.Token);
            string name = Read(request.Buffer).Question.Single().Name;
            ValidatePeer(request, name);
            drainedPeer.Add(PeerRecord(request));
            await RespondAsync(request, name, answer);
        }
        await WaitUntilAsync(() => PendingWorkers() == 0, 3000);
        int queueAfterDrain = QueueOccupancy();
        var retry = QueryAsync(overflowClient, WorkName(queueSize + 1),
            checked((ushort)(firstId + queueSize + 5)));
        var retryPeer = await upstream.ReceiveAsync(timeout.Token);
        await RespondAsync(retryPeer, WorkName(queueSize + 1), answer);
        var retryReply = await retry;
        await AssertNoPeerRequestAsync();
        await server.StopAsync();

        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");
        Console.WriteLine(JsonSerializer.Serialize(new {
            @case = spec.GetProperty("case").GetString(),
            local_case = spec.GetProperty("local_case").GetString(),
            prime = primeReply, warm_at_capacity = warmAtCapacity,
            local_at_capacity = localAtCapacity, duplicate = duplicateReply,
            tcp_duplicate = tcpDuplicateReply, retry = retryReply,
            tasks_at_capacity = tasksAtCapacity, tasks_before_release = tasksBeforeRelease,
            tasks_after_drain = 0, queue_at_capacity = queueAtCapacity,
            queue_before_release = queueBeforeRelease, queue_after_drain = queueAfterDrain,
            tasks_before_local = tasksBeforeLocal, tasks_after_local = tasksAfterLocal,
            queue_before_local = queueBeforeLocal, queue_after_local = queueAfterLocal,
            queue_fill_ms = queueFillMs,
            overflow_observed_ms = dropObservedMs, overflow_had_no_reply = overflowHadNoReply,
            prime_peer = PeerRecord(primePeer), held_peer = PeerRecord(heldPeer),
            retry_peer = PeerRecord(retryPeer), drained_peer = drainedPeer,
            quiet_peer_requests_at_capacity = 0,
            quiet_peer_requests_after_retry = 0,
        }));

        string WorkName(int index) => $"{prefix}{index}.{suffix}";

        UdpClient Client()
        {
            var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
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
            var reply = Read(received.Buffer);
            if (!received.RemoteEndPoint.Equals(endpoint) || !reply.IsResponse ||
                reply.Identifier != id || !reply.Question.Single().Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Uncorrelated admission client reply");
            return new Exchange(Hex(sent), Hex(received.Buffer),
                (int)Stopwatch.GetElapsedTime(start).TotalMilliseconds);
        }

        async Task<TcpExchange> TcpQueryAsync(string name, ushort id)
        {
            byte[] sent = Wire(Request(name, id));
            byte[] framed = new byte[sent.Length + 2];
            framed[0] = checked((byte)(sent.Length >> 8));
            framed[1] = checked((byte)sent.Length);
            sent.CopyTo(framed, 2);
            using var client = new TcpClient();
            long start = Stopwatch.GetTimestamp();
            await client.ConnectAsync(endpoint.Address, endpoint.Port, timeout.Token);
            var stream = client.GetStream();
            await stream.WriteAsync(framed, timeout.Token);
            byte[] header = new byte[2];
            await stream.ReadExactlyAsync(header, timeout.Token);
            int length = header[0] * 256 + header[1];
            if (length < 12)
                throw new InvalidDataException("Admission TCP reply is too short");
            byte[] received = new byte[length];
            await stream.ReadExactlyAsync(received, timeout.Token);
            var reply = Read(received);
            if (!reply.IsResponse || reply.Identifier != id ||
                !reply.Question.Single().Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Uncorrelated admission TCP reply");
            byte[] framedReply = new byte[received.Length + 2];
            header.CopyTo(framedReply, 0);
            received.CopyTo(framedReply, 2);
            return new TcpExchange(Hex(sent), Hex(received), Hex(framed), Hex(framedReply),
                (int)Stopwatch.GetElapsedTime(start).TotalMilliseconds);
        }

        void ValidatePeer(UdpReceiveResult packet, string expectedName)
        {
            var request = Read(packet.Buffer);
            if (!packet.RemoteEndPoint.Address.Equals(IPAddress.Loopback) || request.IsResponse ||
                !request.RecursionDesired || request.CheckingDisabled || request.DnssecOk ||
                request.Question.Count != 1 || request.Question[0].Type != DnsResourceRecordType.A ||
                !request.Question[0].Name.Equals(expectedName, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Unexpected admission peer request");
        }

        async Task RespondAsync(UdpReceiveResult packet, string expectedName, IPAddress address)
        {
            ValidatePeer(packet, expectedName);
            var request = Read(packet.Buffer);
            var record = new DnsResourceRecord(expectedName, DnsResourceRecordType.A, DnsClass.IN,
                ttl, new DnsARecordData(address));
            var response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery,
                false, false, true, true, false, false, DnsResponseCode.NoError,
                request.Question, [record], udpPayloadSize: limit);
            await upstream.SendAsync(Wire(response), packet.RemoteEndPoint, timeout.Token);
        }

        object PeerRecord(UdpReceiveResult packet) => new {
            source = packet.RemoteEndPoint.Address.ToString(),
            name = Read(packet.Buffer).Question.Single().Name,
            query_hex = Hex(packet.Buffer),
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

        async Task AssertNoPeerRequestAsync()
        {
            using var quiet = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            quiet.CancelAfter(observationMs);
            try
            {
                await upstream.ReceiveAsync(quiet.Token);
                throw new InvalidDataException("Unexpected admission peer request in the quiet window");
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
                    throw new InvalidDataException("Original admission task count did not reach the expected state");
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
            throw new InvalidDataException("Unconsumed admission packet bytes");
        return packet;
    }

    private sealed record Exchange(string query_hex, string response_hex, int elapsed_ms);
    private sealed record TcpExchange(string query_hex, string response_hex,
        string framed_query_hex, string framed_response_hex, int elapsed_ms);
}
