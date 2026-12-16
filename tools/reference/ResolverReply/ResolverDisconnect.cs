using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverDisconnect
{
    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies, bool sharedDisconnect, bool dot)
    {
        string name = spec.GetProperty("name").GetString()!;
        var address = IPAddress.Parse(spec.GetProperty("address").GetString()!);
        ushort limit = spec.GetProperty("udp_limit").GetUInt16();
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        int observationMs = spec.GetProperty("observation_ms").GetInt32();
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var upstream = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.12"), 8854));
        using var warmClient = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        warmClient.Connect(endpoint);

        await using var log = new LogManager(true, config);
        await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.DnssecValidation = server.ServeStale = false;
        server.ClientTimeout = spec.GetProperty("client_timeout_ms").GetInt32();
        server.ForwarderTimeout = spec.GetProperty("forwarder_timeout_ms").GetInt32();
        server.ForwarderRetries = 1;
        server.UdpPayloadSize = limit;
        server.Forwarders = [new NameServerAddress((IPEndPoint)upstream.Client.LocalEndPoint!)];
        if (dot)
        {
            server.DnsOverTlsPort = 54059;
            server.SetDnsTlsCertificate(Path.Combine(config, "server.pfx"), "disposable", true);
            server.EnableDnsOverTls = true;
        }
        await server.StartAsync(true);

        var provenance = new Dictionary<string, object> {
            ["process"] = Environment.ProcessId, ["runtime"] = Environment.Version.ToString(),
            ["culture"] = System.Globalization.CultureInfo.CurrentCulture.Name,
            ["assemblies"] = assemblies, ["observation_ms"] = observationMs,
        };
        if (dot)
            provenance["first_transport"] = "dot";
        Console.WriteLine(JsonSerializer.Serialize(provenance));

        var request = new DnsDatagram(firstId, false, DnsOpcode.StandardQuery,
            false, false, true, false, false, false, DnsResponseCode.NoError, [question],
            udpPayloadSize: limit);
        byte[] queryBytes = Wire(request);
        byte[] framed = new byte[queryBytes.Length + 2];
        framed[0] = checked((byte)(queryBytes.Length >> 8));
        framed[1] = checked((byte)queryBytes.Length);
        queryBytes.CopyTo(framed, 2);
        using (var firstClient = new TcpClient())
        {
            await firstClient.ConnectAsync(endpoint.Address, dot ? 54059 : endpoint.Port, timeout.Token);
            await using var firstTls = dot ? new SslStream(firstClient.GetStream()) : null;
            if (firstTls is not null)
                await firstTls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "localhost" }, timeout.Token);
            Stream firstStream = firstTls is null ? firstClient.GetStream() : firstTls;
            await firstStream.WriteAsync(framed, timeout.Token);
            var held = await upstream.ReceiveAsync(timeout.Token);
            var upstreamQuery = Read(held.Buffer);
            if (!held.RemoteEndPoint.Address.Equals(IPAddress.Loopback) || upstreamQuery.IsResponse ||
                !upstreamQuery.RecursionDesired || upstreamQuery.CheckingDisabled || upstreamQuery.DnssecOk ||
                !upstreamQuery.Question.Single().Equals(question))
                throw new InvalidDataException("Unexpected disconnected-work upstream question");

            if (sharedDisconnect)
            {
                long survivorAt = Stopwatch.GetTimestamp();
                var survivor = QueryAsync(warmClient, checked((ushort)(firstId + 1)));
                await Task.Delay(spec.GetProperty("join_delay_ms").GetInt32(), timeout.Token);
                if (survivor.IsCompleted)
                    throw new InvalidDataException("Shared caller completed before disconnect");
                firstClient.Client.Shutdown(SocketShutdown.Both);
                firstClient.Close();
                await Task.Delay(spec.GetProperty("disconnect_observation_ms").GetInt32(), timeout.Token);
                bool survivorPending = !survivor.IsCompleted;
                bool workerPending = PendingWorkers() == 1;
                int sharedBeforeRelease = 1 + await CountQuietPeerRequestsAsync();

                var sharedAnswer = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN,
                    spec.GetProperty("ttl").GetUInt32(), new DnsARecordData(address));
                var sharedReply = new DnsDatagram(upstreamQuery.Identifier, true, DnsOpcode.StandardQuery,
                    false, false, upstreamQuery.RecursionDesired, true, false, false,
                    DnsResponseCode.NoError, upstreamQuery.Question, [sharedAnswer], udpPayloadSize: limit);
                byte[] sharedResponseBytes = Wire(sharedReply);
                await upstream.SendAsync(sharedResponseBytes, held.RemoteEndPoint, timeout.Token);
                var survived = await survivor;
                int survivorElapsedMs = (int)Stopwatch.GetElapsedTime(survivorAt).TotalMilliseconds;
                await WaitUntilAsync(() => PendingWorkers() == 0);
                var sharedWarm = await QueryAsync(warmClient, checked((ushort)(firstId + 2)));
                int sharedAfterRelease = await CountQuietPeerRequestsAsync();
                await server.StopAsync();

                if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
                    throw new InvalidOperationException("Excluded advisory dependency loaded");
                Console.WriteLine(JsonSerializer.Serialize(new {
                    @case = spec.GetProperty("case").GetString(), tcp_query_hex = Hex(framed),
                    disconnected_before_release = true, survivor_pending_after_disconnect = survivorPending,
                    worker_pending_after_disconnect = workerPending, worker_released_after_reply = true,
                    survivor_elapsed_ms = survivorElapsedMs, survivor = survived, warm = sharedWarm,
                    peer = new { source = held.RemoteEndPoint.Address.ToString(),
                        query_hex = Hex(held.Buffer), response_hex = Hex(sharedResponseBytes) },
                    peer_requests_before_release = sharedBeforeRelease,
                    peer_requests_after_release = sharedAfterRelease,
                }));
                return;
            }

            int disconnectWaitMs = spec.GetProperty("disconnect_wait_ms").GetInt32();
            if (disconnectWaitMs <= server.ClientTimeout)
                throw new InvalidDataException("Disconnect observation must extend past the client timeout");
            long disconnectedAt = Stopwatch.GetTimestamp();
            firstClient.Client.Shutdown(SocketShutdown.Both);
            firstClient.Close();
            await Task.Delay(disconnectWaitMs, timeout.Token);
            int elapsedAfterDisconnect = (int)Stopwatch.GetElapsedTime(disconnectedAt).TotalMilliseconds;
            if (elapsedAfterDisconnect < server.ClientTimeout)
                throw new InvalidDataException("Worker was checked before the client timeout");
            bool pendingWorker = PendingWorkers() == 1;
            int beforeRelease = 1 + await CountQuietPeerRequestsAsync();

            var answer = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN,
                spec.GetProperty("ttl").GetUInt32(), new DnsARecordData(address));
            var upstreamReply = new DnsDatagram(upstreamQuery.Identifier, true, DnsOpcode.StandardQuery,
                false, false, upstreamQuery.RecursionDesired, true, false, false,
                DnsResponseCode.NoError, upstreamQuery.Question, [answer], udpPayloadSize: limit);
            byte[] responseBytes = Wire(upstreamReply);
            await upstream.SendAsync(responseBytes, held.RemoteEndPoint, timeout.Token);
            await WaitUntilAsync(() => PendingWorkers() == 0);
            var warm = await QueryAsync(warmClient, checked((ushort)(firstId + 1)));
            int afterRelease = await CountQuietPeerRequestsAsync();
            await server.StopAsync();

            if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
                throw new InvalidOperationException("Excluded advisory dependency loaded");
            Console.WriteLine(JsonSerializer.Serialize(new {
                @case = spec.GetProperty("case").GetString(), tcp_query_hex = Hex(framed),
                disconnected_before_release = true,
                worker_observed_after_ms = elapsedAfterDisconnect,
                worker_pending_after_disconnect = pendingWorker, worker_released_after_reply = true,
                peer = new { source = held.RemoteEndPoint.Address.ToString(),
                    query_hex = Hex(held.Buffer), response_hex = Hex(responseBytes) },
                peer_requests_before_release = beforeRelease,
                peer_requests_after_release = afterRelease, warm,
            }));
        }

        int PendingWorkers()
        {
            const BindingFlags privateInstance = BindingFlags.Instance | BindingFlags.NonPublic;
            var tasks = typeof(DnsServer).GetField("_resolverTasks", privateInstance)!.GetValue(server)!;
            return (int)tasks.GetType().GetProperty("Count")!.GetValue(tasks)!;
        }

        async Task<Exchange> QueryAsync(UdpClient client, ushort identifier)
        {
            var request = new DnsDatagram(identifier, false, DnsOpcode.StandardQuery,
                false, false, true, false, false, false, DnsResponseCode.NoError, [question],
                udpPayloadSize: limit);
            byte[] sent = Wire(request);
            await client.SendAsync(sent, timeout.Token);
            var received = await client.ReceiveAsync(timeout.Token);
            var reply = Read(received.Buffer);
            if (!received.RemoteEndPoint.Equals(endpoint) || !reply.IsResponse ||
                reply.Identifier != identifier || !reply.Question.Single().Equals(question))
                throw new InvalidDataException("Uncorrelated disconnected-work warm reply");
            return new Exchange(Hex(sent), Hex(received.Buffer));
        }

        async Task<int> CountQuietPeerRequestsAsync()
        {
            using var quiet = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            quiet.CancelAfter(observationMs);
            try
            {
                await upstream.ReceiveAsync(quiet.Token);
                throw new InvalidDataException("Unexpected disconnected-work peer request in the quiet window");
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
            throw new InvalidDataException("Unconsumed disconnected-work packet bytes");
        return packet;
    }

    private sealed record Exchange(string query_hex, string response_hex);
}
