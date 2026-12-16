using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverStaleSharing
{
    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies, bool ineligible)
    {
        string name = spec.GetProperty("name").GetString()!;
        var oldAddress = IPAddress.Parse(spec.GetProperty("old_address").GetString()!);
        var newAddress = IPAddress.Parse(spec.GetProperty("new_address").GetString()!);
        ushort limit = spec.GetProperty("udp_limit").GetUInt16();
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        int observationMs = spec.GetProperty("observation_ms").GetInt32();
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using var upstream = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.12"), 8854));
        using var firstClient = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var secondClient = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        firstClient.Connect(endpoint);
        secondClient.Connect(endpoint);

        await using var log = new LogManager(true, config);
        await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.DnssecValidation = false;
        server.ServeStale = true;
        server.ServeStaleMaxWaitTime = spec.GetProperty("refresh_wait_ms").GetInt32();
        server.ClientTimeout = spec.GetProperty("client_timeout_ms").GetInt32();
        server.ForwarderTimeout = spec.GetProperty("forwarder_timeout_ms").GetInt32();
        server.ForwarderRetries = 1;
        server.UdpPayloadSize = limit;
        server.Forwarders = [new NameServerAddress((IPEndPoint)upstream.Client.LocalEndPoint!)];
        var cache = server.CacheZoneManager;
        cache.MinimumRecordTtl = 0;
        cache.ServeStaleAnswerTtl = spec.GetProperty("stale_answer_ttl").GetUInt32();
        cache.ServeStaleResetTtl = spec.GetProperty("expiry_reset_ttl").GetUInt32();
        cache.ServeStaleTtl = spec.GetProperty("stale_window").GetUInt32();
        await server.StartAsync(true);

        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = System.Globalization.CultureInfo.CurrentCulture.Name, assemblies,
            observation_ms = observationMs,
        }));

        var primeTask = QueryAsync(firstClient, firstId);
        var primeHeld = await upstream.ReceiveAsync(timeout.Token);
        var primePeer = await RespondAsync(primeHeld, oldAddress, spec.GetProperty("prime_ttl").GetUInt32());
        var prime = await primeTask;
        var cacheQuery = Request(0);
        await WaitUntilAsync(() => cache.Query(cacheQuery, false) is null);
        if (ineligible)
            await WaitUntilAsync(() => cache.Query(cacheQuery, true) is null);
        bool staleEligible = cache.Query(cacheQuery, true) is not null;

        var firstTask = QueryAsync(firstClient, checked((ushort)(firstId + 1)));
        var refreshHeld = await upstream.ReceiveAsync(timeout.Token);
        if (firstTask.IsCompleted)
            throw new InvalidDataException("Stale caller completed before the peer refresh was observed");
        await Task.Delay(spec.GetProperty("join_delay_ms").GetInt32(), timeout.Token);
        if (firstTask.IsCompleted)
            throw new InvalidDataException("First stale caller completed before the second joined");
        var secondTask = QueryAsync(secondClient, checked((ushort)(firstId + 2)));
        Exchange first;
        Exchange second;
        bool secondPending;
        bool workerPendingAtFirst;
        bool workerPendingAfterBoth;
        bool firstPendingAfterWait = false;
        bool secondPendingAfterWait = false;
        bool workerPendingBeforeRelease = false;
        object refreshPeer;
        if (ineligible)
        {
            int afterJoin = spec.GetProperty("release_delay_ms").GetInt32() - spec.GetProperty("join_delay_ms").GetInt32();
            if (afterJoin < spec.GetProperty("refresh_wait_ms").GetInt32())
                throw new InvalidDataException("Ineligible release must outlast the stale wait");
            await Task.Delay(afterJoin, timeout.Token);
            firstPendingAfterWait = !firstTask.IsCompleted;
            secondPendingAfterWait = !secondTask.IsCompleted;
            workerPendingBeforeRelease = PendingWorkers() == 1;
            await CountQuietPeerRequestsAsync();
            secondPending = false;
            workerPendingAtFirst = false;
            workerPendingAfterBoth = false;
            refreshPeer = await RespondAsync(refreshHeld, newAddress, spec.GetProperty("refresh_ttl").GetUInt32());
            first = await firstTask;
            second = await secondTask;
        }
        else
        {
            first = await firstTask;
            secondPending = !secondTask.IsCompleted;
            workerPendingAtFirst = PendingWorkers() == 1;
            second = await secondTask;
            workerPendingAfterBoth = PendingWorkers() == 1;
            await CountQuietPeerRequestsAsync();
            refreshPeer = await RespondAsync(refreshHeld, newAddress, spec.GetProperty("refresh_ttl").GetUInt32());
        }
        await WaitUntilAsync(() => PendingWorkers() == 0);
        var warm = await QueryAsync(firstClient, checked((ushort)(firstId + 3)));
        await CountQuietPeerRequestsAsync();
        await server.StopAsync();

        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");
        var result = new Dictionary<string, object?> {
            ["case"] = spec.GetProperty("case").GetString(), ["prime"] = prime,
            ["first"] = first, ["second"] = second, ["warm"] = warm,
            ["stale_eligible_before_refresh"] = staleEligible,
        };
        if (ineligible)
        {
            result["first_pending_after_wait"] = firstPendingAfterWait;
            result["second_pending_after_wait"] = secondPendingAfterWait;
            result["worker_pending_before_release"] = workerPendingBeforeRelease;
        }
        else
        {
            result["second_pending_at_first_stale"] = secondPending;
            result["worker_pending_at_first_stale"] = workerPendingAtFirst;
            result["worker_pending_after_both_stale"] = workerPendingAfterBoth;
        }
        result["worker_released_after_reply"] = true;
        result["peer_prime"] = primePeer;
        result["peer_refresh"] = refreshPeer;
        result["peer_requests_before_release"] = 1;
        result["peer_requests_after_release"] = 0;
        Console.WriteLine(JsonSerializer.Serialize(result));

        DnsDatagram Request(ushort identifier) => new(identifier, false, DnsOpcode.StandardQuery,
            false, false, true, false, false, false, DnsResponseCode.NoError, [question],
            udpPayloadSize: limit);

        async Task<Exchange> QueryAsync(UdpClient client, ushort identifier)
        {
            byte[] sent = Wire(Request(identifier));
            long start = Stopwatch.GetTimestamp();
            await client.SendAsync(sent, timeout.Token);
            var received = await client.ReceiveAsync(timeout.Token);
            var reply = Read(received.Buffer);
            if (!received.RemoteEndPoint.Equals(endpoint) || !reply.IsResponse ||
                reply.Identifier != identifier || !reply.Question.Single().Equals(question))
                throw new InvalidDataException("Uncorrelated stale-sharing client reply");
            return new Exchange(Hex(sent), Hex(received.Buffer),
                (int)Stopwatch.GetElapsedTime(start).TotalMilliseconds);
        }

        async Task<object> RespondAsync(UdpReceiveResult packet, IPAddress address, uint ttl)
        {
            var request = Read(packet.Buffer);
            if (!packet.RemoteEndPoint.Address.Equals(IPAddress.Loopback) || request.IsResponse ||
                !request.RecursionDesired || request.CheckingDisabled || request.DnssecOk ||
                !request.Question.Single().Equals(question))
                throw new InvalidDataException("Unexpected stale-sharing peer question");
            var answer = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN,
                ttl, new DnsARecordData(address));
            var response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery,
                false, false, request.RecursionDesired, true, false, false,
                DnsResponseCode.NoError, request.Question, [answer], udpPayloadSize: limit);
            byte[] bytes = Wire(response);
            await upstream.SendAsync(bytes, packet.RemoteEndPoint, timeout.Token);
            return new { source = packet.RemoteEndPoint.Address.ToString(),
                query_hex = Hex(packet.Buffer), response_hex = Hex(bytes) };
        }

        int PendingWorkers()
        {
            const BindingFlags privateInstance = BindingFlags.Instance | BindingFlags.NonPublic;
            var tasks = typeof(DnsServer).GetField("_resolverTasks", privateInstance)!.GetValue(server)!;
            return (int)tasks.GetType().GetProperty("Count")!.GetValue(tasks)!;
        }

        async Task WaitUntilAsync(Func<bool> ready)
        {
            long start = Stopwatch.GetTimestamp();
            while (!ready())
            {
                if (Stopwatch.GetElapsedTime(start) > TimeSpan.FromSeconds(ineligible ? 15 : 3))
                    throw new InvalidDataException("Stale-sharing cache or worker transition did not occur");
                await Task.Delay(10, timeout.Token);
            }
        }

        async Task CountQuietPeerRequestsAsync()
        {
            using var quiet = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            quiet.CancelAfter(observationMs);
            try
            {
                await upstream.ReceiveAsync(quiet.Token);
                throw new InvalidDataException("Unexpected stale-sharing peer request in the quiet window");
            }
            catch (OperationCanceledException) when (!timeout.IsCancellationRequested && quiet.IsCancellationRequested)
            {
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
            throw new InvalidDataException("Unconsumed stale-sharing packet bytes");
        return packet;
    }

    private sealed record Exchange(string query_hex, string response_hex, int elapsed_ms);
}
