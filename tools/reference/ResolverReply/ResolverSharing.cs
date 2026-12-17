using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverSharing
{
    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies, bool allExpired, bool recovery, string secondTransport)
    {
        bool dot = secondTransport == "dot";
        bool doh2 = secondTransport == "doh2";
        string name = spec.GetProperty("name").GetString()!;
        var address = IPAddress.Parse(spec.GetProperty("address").GetString()!);
        ushort limit = spec.GetProperty("udp_limit").GetUInt16();
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        int observationMs = spec.GetProperty("observation_ms").GetInt32();
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(doh2 ? 20 : 8));
        using var upstream = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.12"), 8854));
        using var firstClient = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var secondClient = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        firstClient.Connect(endpoint);
        secondClient.Connect(endpoint);

        await using var log = new LogManager(true, config);
        await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.DnssecValidation = server.ServeStale = false;
        server.ClientTimeout = spec.GetProperty("client_timeout_ms").GetInt32();
        server.ForwarderTimeout = spec.GetProperty("forwarder_timeout_ms").GetInt32();
        server.ForwarderRetries = 1;
        server.UdpPayloadSize = limit;
        server.Forwarders = [new NameServerAddress((IPEndPoint)upstream.Client.LocalEndPoint!)];
        if (dot || doh2)
        {
            if (dot)
                server.DnsOverTlsPort = 54059;
            else
                server.DnsOverHttpsPort = 54059;
            server.SetDnsTlsCertificate(Path.Combine(config, "server.pfx"), "disposable", true);
            server.EnableDnsOverTls = dot;
            server.EnableDnsOverHttps = doh2;
        }
        await server.StartAsync(true);

        using var tlsClient = dot ? new TcpClient() : null;
        if (tlsClient is not null)
            await tlsClient.ConnectAsync(IPAddress.Loopback, 54059, timeout.Token);
        await using var tls = tlsClient is null ? null : new SslStream(tlsClient.GetStream());
        if (tls is not null)
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "localhost" }, timeout.Token);
        using var http = doh2 ? new HttpClient() : null;

        var provenance = new Dictionary<string, object> {
            ["process"] = Environment.ProcessId, ["runtime"] = Environment.Version.ToString(),
            ["culture"] = System.Globalization.CultureInfo.CurrentCulture.Name,
            ["assemblies"] = assemblies, ["observation_ms"] = observationMs,
        };
        if (dot || doh2)
            provenance["second_transport"] = secondTransport;
        Console.WriteLine(JsonSerializer.Serialize(provenance));

        var first = QueryAsync(firstClient, firstId);
        var held = await upstream.ReceiveAsync(timeout.Token);
        var upstreamQuery = Read(held.Buffer);
        if (!held.RemoteEndPoint.Address.Equals(IPAddress.Loopback) || upstreamQuery.IsResponse ||
            !upstreamQuery.RecursionDesired || upstreamQuery.CheckingDisabled || upstreamQuery.DnssecOk ||
            !upstreamQuery.Question.Single().Equals(question))
            throw new InvalidDataException("Unexpected shared-work upstream question");
        if (admission)
        {
            // Hold one real lookup. Fill the unmodified queue with counted callbacks
            // rather than manufacturing a large set of independent DNS clients.
            const BindingFlags flags = BindingFlags.Instance | BindingFlags.NonPublic;
            var queue = typeof(DnsServer).GetMethod("TryQueueResolverTask", flags)!;
            var dispatch = typeof(DnsServer).GetMethod("ProcessRequestAsync", flags)!;
            int completedTasks = 0;
            Func<object, Task> marker = _ =>
            {
                Interlocked.Increment(ref completedTasks);
                return Task.CompletedTask;
            };
            bool Enqueue() => (bool)queue.Invoke(server, [marker, null])!;
            var ttl = spec.GetProperty("ttl").GetUInt32();
            await AnswerAsync(held, address, ttl);
            var prime = await first;
            await IdleAsync();
            var active = new DnsQuestionRecord("active." + name, DnsResourceRecordType.A, DnsClass.IN);
            var other = new DnsQuestionRecord("other." + name, DnsResourceRecordType.A, DnsClass.IN);
            var lead = QueryAsync(firstClient, ++firstId, active);
            var blocked = await upstream.ReceiveAsync(timeout.Token);
            if (!Read(blocked.Buffer).Question.Single().Equals(active) || PendingWorkers() != 1)
                throw new InvalidDataException("Missing held lookup");
            int queued = 0;
            while (queued < 51 && Enqueue()) queued++;
            if (queued != 50 || completedTasks != 0)
                throw new InvalidDataException($"Unexpected capacity {queued}, completed {completedTasks}");
            var join = QueryAsync(secondClient, ++firstId, active);
            using var observer = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            observer.Connect(endpoint);
            var warmHit = await QueryAsync(observer, ++firstId);
            var cold = new DnsDatagram(++firstId, false, DnsOpcode.StandardQuery,
                false, false, true, false, false, false, DnsResponseCode.NoError, [other], udpPayloadSize: limit);
            // Confirm the dispatch outcome independently of observing UDP silence.
            var outcome = await (Task<DnsDatagram>)dispatch.Invoke(server, [
                cold, (IPEndPoint)observer.Client.LocalEndPoint!, DnsTransportProtocol.Udp, true])!;
            if (outcome is not null)
                throw new InvalidDataException("Unexpected saturated dispatch reply");
            await observer.SendAsync(Wire(cold), timeout.Token);
            await CountQuietPeerRequestsAsync();
            if (observer.Available != 0 || PendingWorkers() != 1 || lead.IsCompleted || join.IsCompleted || Enqueue())
                throw new InvalidDataException("Unexpected traffic or slot change at capacity");
            await AnswerAsync(blocked, address, ttl);
            var one = await lead;
            var two = await join;
            await IdleAsync();
            while (Volatile.Read(ref completedTasks) != queued)
                await Task.Delay(1, timeout.Token);
            var retry = QueryAsync(observer, ++firstId, other);
            var retried = await upstream.ReceiveAsync(timeout.Token);
            if (!Read(retried.Buffer).Question.Single().Equals(other))
                throw new InvalidDataException("Missing recovery lookup");
            await AnswerAsync(retried, address, ttl);
            var recovered = await retry;
            await IdleAsync();
            await CountQuietPeerRequestsAsync();
            var remaining = PendingWorkers();
            await server.StopAsync();
            if (AppDomain.CurrentDomain.GetAssemblies().Any(a => a.GetName().Name == "Microsoft.Bcl.Cryptography"))
                throw new InvalidOperationException("Excluded advisory dependency loaded");
            Console.WriteLine(JsonSerializer.Serialize(new {
                queued, completedTasks, remaining, dropped = outcome is null,
                steps = new[] {prime, one, two, warmHit, recovered},
                peer = new[] {Hex(held.Buffer), Hex(blocked.Buffer), Hex(retried.Buffer)}
            }));
            return;
        }
        if (spec.GetProperty("case").GetString() == "S05-PREFETCH-001")
        {
            var ttl = spec.GetProperty("ttl").GetUInt32();
            var replacement = IPAddress.Parse(spec.GetProperty("replacement").GetString()!);
            var steps = new List<Exchange>();
            await AnswerAsync(held, address, ttl);
            steps.Add(await first);
            await IdleAsync();
            steps.Add(await QueryAsync(firstClient, ++firstId));
            await CountQuietPeerRequestsAsync();
            server.EnableCachePrefetch = true;
            server.CachePrefetchTrigger = (int)ttl;
            server.CachePrefetchEligibility = (int)ttl + 1;
            steps.Add(await QueryAsync(firstClient, ++firstId));
            await CountQuietPeerRequestsAsync();
            server.CachePrefetchEligibility = (int)ttl;
            server.CachePrefetchTrigger = 1;
            steps.Add(await QueryAsync(firstClient, ++firstId));
            await CountQuietPeerRequestsAsync();
            server.CachePrefetchTrigger = (int)ttl;
            steps.Add(await QueryAsync(firstClient, ++firstId));
            UdpReceiveResult refresh;
            try
            {
                refresh = await upstream.ReceiveAsync(timeout.Token);
            }
            catch (OperationCanceledException) when (timeout.IsCancellationRequested)
            {
                var observed = Read(Convert.FromHexString(steps[^1].response_hex)).Answer.Single().TTL;
                Console.Error.WriteLine($"Missing refresh by the capture deadline. Cached TTL {observed}, " +
                    $"trigger {server.CachePrefetchTrigger}, minimum {server.CacheZoneManager.MinimumRecordTtl}, " +
                    $"eligibility {server.CachePrefetchEligibility}, workers {PendingWorkers()}.");
                Environment.ExitCode = 1;
                return;
            }
            var next = Read(refresh.Buffer);
            if (!refresh.RemoteEndPoint.Address.Equals(IPAddress.Loopback) || next.IsResponse ||
                !next.RecursionDesired || next.CheckingDisabled || next.DnssecOk ||
                !next.Question.Single().Equals(question))
                throw new InvalidDataException("Unexpected refresh request");
            steps.Add(await QueryAsync(secondClient, ++firstId));
            if (PendingWorkers() != 1)
                throw new InvalidDataException("Expected a single retained refresh");
            await CountQuietPeerRequestsAsync();
            await AnswerAsync(refresh, replacement, spec.GetProperty("replacement_ttl").GetUInt32());
            await IdleAsync();
            steps.Add(await QueryAsync(firstClient, ++firstId));
            await CountQuietPeerRequestsAsync();
            await server.StopAsync();
            if (AppDomain.CurrentDomain.GetAssemblies().Any(a => a.GetName().Name == "Microsoft.Bcl.Cryptography"))
                throw new InvalidOperationException("Excluded advisory dependency loaded");
            Console.WriteLine(JsonSerializer.Serialize(new {
                steps, upstream = new[] { Hex(held.Buffer), Hex(refresh.Buffer) }
            }));
            return;
        }

        async Task IdleAsync()
        {
            while (PendingWorkers() != 0)
                await Task.Delay(2, timeout.Token);
        }

        async Task AnswerAsync(UdpReceiveResult packet, IPAddress value, uint lifetime)
        {
            var incoming = Read(packet.Buffer);
            var record = new DnsResourceRecord(incoming.Question.Single().Name, DnsResourceRecordType.A, DnsClass.IN,
                lifetime, new DnsARecordData(value));
            var reply = new DnsDatagram(incoming.Identifier, true, DnsOpcode.StandardQuery,
                false, false, true, true, false, false, DnsResponseCode.NoError,
                incoming.Question, [record], udpPayloadSize: limit);
            await upstream.SendAsync(Wire(reply), packet.RemoteEndPoint, timeout.Token);
        }

        int peerRequestsBeforeRelease = 1;

        await Task.Delay(spec.GetProperty("join_delay_ms").GetInt32(), timeout.Token);
        if (first.IsCompleted)
            throw new InvalidDataException("First caller completed before the second joined");
        var second = dot ? QueryDotAsync(tls!, checked((ushort)(firstId + 1)))
            : doh2 ? QueryDoh2Async(http!, checked((ushort)(firstId + 1)))
            : QueryAsync(secondClient, checked((ushort)(firstId + 1)));
        var expired = await first;
        if (second.IsCompleted)
            throw new InvalidDataException("Second caller completed before the upstream release");
        bool pendingWorker = PendingWorkers() == 1;
        peerRequestsBeforeRelease += await CountQuietPeerRequestsAsync();
        bool pendingAfterBoth = false;
        if (allExpired)
        {
            var secondExpired = await second;
            if (secondExpired.elapsed_ms < spec.GetProperty("client_timeout_ms").GetInt32() - 100)
                throw new InvalidDataException("Second caller completed before its own deadline");
            pendingAfterBoth = PendingWorkers() == 1;
            peerRequestsBeforeRelease += await CountQuietPeerRequestsAsync();
        }

        var answer = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN,
            spec.GetProperty("ttl").GetUInt32(), new DnsARecordData(address));
        var upstreamReply = new DnsDatagram(upstreamQuery.Identifier, true, DnsOpcode.StandardQuery,
            false, false, upstreamQuery.RecursionDesired, true, false, false,
            DnsResponseCode.NoError, upstreamQuery.Question, [answer], udpPayloadSize: limit);
        byte[] responseBytes = Wire(upstreamReply);
        await upstream.SendAsync(responseBytes, held.RemoteEndPoint, timeout.Token);
        var completed = await second;
        if (recovery)
            await WaitUntilAsync(() => PendingWorkers() == 0);
        var warm = await QueryAsync(firstClient, checked((ushort)(firstId + 2)));
        int peerRequestsAfterRelease = await CountQuietPeerRequestsAsync();
        Exchange? fresh = null;
        object? freshPeer = null;
        if (recovery)
        {
            string freshName = spec.GetProperty("fresh_name").GetString()!;
            var freshAddress = IPAddress.Parse(spec.GetProperty("fresh_address").GetString()!);
            var freshQuestion = new DnsQuestionRecord(freshName, DnsResourceRecordType.A, DnsClass.IN);
            var freshTask = QueryAsync(secondClient, checked((ushort)(firstId + 3)), freshQuestion);
            var freshHeld = await upstream.ReceiveAsync(timeout.Token);
            var freshUpstreamQuery = Read(freshHeld.Buffer);
            if (!freshHeld.RemoteEndPoint.Address.Equals(IPAddress.Loopback) ||
                freshUpstreamQuery.IsResponse || !freshUpstreamQuery.Question.Single().Equals(freshQuestion))
                throw new InvalidDataException("Fresh recovery query did not reach the peer");
            var freshAnswer = new DnsResourceRecord(freshName, DnsResourceRecordType.A, DnsClass.IN,
                spec.GetProperty("ttl").GetUInt32(), new DnsARecordData(freshAddress));
            var freshReply = new DnsDatagram(freshUpstreamQuery.Identifier, true, DnsOpcode.StandardQuery,
                false, false, freshUpstreamQuery.RecursionDesired, true, false, false,
                DnsResponseCode.NoError, freshUpstreamQuery.Question, [freshAnswer], udpPayloadSize: limit);
            byte[] freshResponseBytes = Wire(freshReply);
            await upstream.SendAsync(freshResponseBytes, freshHeld.RemoteEndPoint, timeout.Token);
            fresh = await freshTask;
            freshPeer = new { source = freshHeld.RemoteEndPoint.Address.ToString(),
                query_hex = Hex(freshHeld.Buffer), response_hex = Hex(freshResponseBytes) };
            await WaitUntilAsync(() => PendingWorkers() == 0);
            await CountQuietPeerRequestsAsync();
        }
        await server.StopAsync();

        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");
        var result = new Dictionary<string, object?> {
            ["case"] = spec.GetProperty("case").GetString(), ["first"] = expired,
            ["second"] = completed, ["warm"] = warm,
            ["second_pending_at_first_reply"] = true,
            ["worker_pending_at_first_reply"] = pendingWorker,
            ["peer"] = new { source = held.RemoteEndPoint.Address.ToString(),
                query_hex = Hex(held.Buffer), response_hex = Hex(responseBytes) },
            ["peer_requests_before_release"] = peerRequestsBeforeRelease,
            ["peer_requests_after_release"] = peerRequestsAfterRelease,
        };
        if (allExpired)
            result["worker_pending_after_both_replies"] = pendingAfterBoth;
        if (recovery)
        {
            result["worker_released_after_reply"] = true;
            result["fresh"] = fresh;
            result["fresh_peer"] = freshPeer;
            result["fresh_peer_requests"] = 1;
            result["peer_requests_after_fresh"] = 0;
        }
        Console.WriteLine(JsonSerializer.Serialize(result));

        int PendingWorkers()
        {
            const BindingFlags privateInstance = BindingFlags.Instance | BindingFlags.NonPublic;
            var tasks = typeof(DnsServer).GetField("_resolverTasks", privateInstance)!.GetValue(server)!;
            return (int)tasks.GetType().GetProperty("Count")!.GetValue(tasks)!;
        }

        async Task<Exchange> QueryAsync(UdpClient client, ushort identifier, DnsQuestionRecord? selected = null)
        {
            var selectedQuestion = selected ?? question;
            var request = new DnsDatagram(identifier, false, DnsOpcode.StandardQuery,
                false, false, true, false, false, false, DnsResponseCode.NoError, [selectedQuestion],
                udpPayloadSize: limit);
            byte[] sent = Wire(request);
            long start = Stopwatch.GetTimestamp();
            await client.SendAsync(sent, timeout.Token);
            var received = await client.ReceiveAsync(timeout.Token);
            var reply = Read(received.Buffer);
            if (!received.RemoteEndPoint.Equals(endpoint) || !reply.IsResponse ||
                reply.Identifier != identifier || !reply.Question.Single().Equals(selectedQuestion))
                throw new InvalidDataException("Uncorrelated shared-work client reply");
            return new Exchange(Hex(sent), Hex(received.Buffer),
                (int)Stopwatch.GetElapsedTime(start).TotalMilliseconds);
        }

        async Task<Exchange> QueryDotAsync(SslStream stream, ushort identifier)
        {
            var request = new DnsDatagram(identifier, false, DnsOpcode.StandardQuery,
                false, false, true, false, false, false, DnsResponseCode.NoError, [question],
                udpPayloadSize: limit);
            byte[] sent = Wire(request);
            byte[] frame = new byte[sent.Length + 2];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(frame, checked((ushort)sent.Length));
            sent.CopyTo(frame, 2);
            long start = Stopwatch.GetTimestamp();
            await stream.WriteAsync(frame, timeout.Token);
            await stream.FlushAsync(timeout.Token);
            byte[] size = new byte[2];
            await stream.ReadExactlyAsync(size, timeout.Token);
            int length = System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(size);
            if (length == 0)
                throw new InvalidDataException("Empty DoT shared-work reply");
            byte[] received = new byte[length];
            await stream.ReadExactlyAsync(received, timeout.Token);
            var reply = Read(received);
            if (!reply.IsResponse || reply.Identifier != identifier || !reply.Question.Single().Equals(question))
                throw new InvalidDataException("Uncorrelated DoT shared-work reply");
            return new Exchange(Hex(sent), Hex(received),
                (int)Stopwatch.GetElapsedTime(start).TotalMilliseconds);
        }

        async Task<Exchange> QueryDoh2Async(HttpClient client, ushort identifier)
        {
            var request = new DnsDatagram(identifier, false, DnsOpcode.StandardQuery,
                false, false, true, false, false, false, DnsResponseCode.NoError, [question],
                udpPayloadSize: limit);
            byte[] sent = Wire(request);
            using var message = new HttpRequestMessage(HttpMethod.Post, "https://localhost:54059/dns-query") {
                Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                Content = new ByteArrayContent(sent),
            };
            message.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));
            message.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
            long start = Stopwatch.GetTimestamp();
            using var response = await client.SendAsync(message, timeout.Token);
            response.EnsureSuccessStatusCode();
            if (response.Version != HttpVersion.Version20 ||
                response.Content.Headers.ContentType?.MediaType != "application/dns-message")
                throw new InvalidDataException("DoH2 shared-work response protocol differs");
            byte[] received = await response.Content.ReadAsByteArrayAsync(timeout.Token);
            var reply = Read(received);
            if (!reply.IsResponse || reply.Identifier != identifier || !reply.Question.Single().Equals(question))
                throw new InvalidDataException("Uncorrelated DoH2 shared-work reply");
            return new Exchange(Hex(sent), Hex(received),
                (int)Stopwatch.GetElapsedTime(start).TotalMilliseconds);
        }

        async Task<int> CountQuietPeerRequestsAsync()
        {
            using var quiet = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            quiet.CancelAfter(observationMs);
            try
            {
                await upstream.ReceiveAsync(quiet.Token);
                throw new InvalidDataException("Unexpected shared-work peer request in the quiet window");
            }
            catch (OperationCanceledException) when (!timeout.IsCancellationRequested && quiet.IsCancellationRequested)
            {
                return 0;
            }
        }

        async Task WaitUntilAsync(Func<bool> ready)
        {
            while (!ready())
                await Task.Delay(10, timeout.Token);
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
            throw new InvalidDataException("Unconsumed shared-work packet bytes");
        return packet;
    }

    private sealed record Exchange(string query_hex, string response_hex, int elapsed_ms);
}
