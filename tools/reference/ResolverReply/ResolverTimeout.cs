using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverTimeout
{
    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies, bool fallback = false, bool concurrent = false)
    {
        string name = spec.GetProperty("name").GetString()!;
        var address = IPAddress.Parse(spec.GetProperty("new_address").GetString()!);
        ushort limit = spec.GetProperty("udp_limit").GetUInt16();
        ushort nextId = spec.GetProperty("first_id").GetUInt16();
        int quietMs = spec.GetProperty("quiet_window_ms").GetInt32();
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var upstream = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var concurrentClient = concurrent ? new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)) : null;
        var peerEndpoint = (IPEndPoint)upstream.Client.LocalEndPoint!;
        var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
        client.Connect(endpoint);
        concurrentClient?.Connect(endpoint);

        await using var log = new LogManager(true, config);
        await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.DnssecValidation = server.ServeStale = false;
        server.ClientTimeout = spec.GetProperty("client_timeout_ms").GetInt32();
        server.ForwarderTimeout = spec.GetProperty("forwarder_timeout_ms").GetInt32();
        server.ForwarderRetries = spec.GetProperty("forwarder_retries").GetInt32();
        server.UdpPayloadSize = limit;
        server.Forwarders = [new NameServerAddress(peerEndpoint)];
        server.CacheZoneManager.MinimumRecordTtl = 0;
        await server.StartAsync(true);

        if (concurrent)
            Console.WriteLine(JsonSerializer.Serialize(new {
                process = Environment.ProcessId, runtime = Environment.Version.ToString(),
                culture = CultureInfo.CurrentCulture.Name, assemblies,
                upstream_port = peerEndpoint.Port, quiet_window_ms = quietMs,
                client_timeout_ms = server.ClientTimeout,
                forwarder_timeout_ms = server.ForwarderTimeout,
                forwarder_retries = server.ForwarderRetries, concurrent = true,
            }));
        else if (fallback)
            Console.WriteLine(JsonSerializer.Serialize(new {
                process = Environment.ProcessId, runtime = Environment.Version.ToString(),
                culture = CultureInfo.CurrentCulture.Name, assemblies,
                upstream_port = peerEndpoint.Port, quiet_window_ms = quietMs,
                client_timeout_ms = server.ClientTimeout,
                forwarder_timeout_ms = server.ForwarderTimeout,
                forwarder_retries = server.ForwarderRetries, fallback = true,
            }));
        else
            Console.WriteLine(JsonSerializer.Serialize(new {
                process = Environment.ProcessId, runtime = Environment.Version.ToString(),
                culture = CultureInfo.CurrentCulture.Name, assemblies,
                upstream_port = peerEndpoint.Port, quiet_window_ms = quietMs,
                client_timeout_ms = server.ClientTimeout,
                forwarder_timeout_ms = server.ForwarderTimeout,
                forwarder_retries = server.ForwarderRetries,
            }));

        if (concurrent)
        {
            var firstLookup = QueryAsync(Request(nextId++));
            var concurrentFirstPeer = RecordPeer(await upstream.ReceiveAsync(timeout.Token));
            if (firstLookup.IsCompleted)
                throw new InvalidDataException("Client replied before concurrent EDNS timeout control");
            var plainPacket = await upstream.ReceiveAsync(timeout.Token);
            var plainPeer = RecordPeer(plainPacket);
            var secondLookup = QueryAsync(Request(nextId++, true), concurrentClient!);
            var whileHeld = new List<PeerQuery>();
            await CollectForAsync(whileHeld, quietMs);
            if (firstLookup.IsCompleted || secondLookup.IsCompleted)
                throw new InvalidDataException("Concurrent client replied before plain retry release");
            await SendAnswerAsync(plainPacket);
            var concurrentFirst = await firstLookup;
            var second = await secondLookup;
            var concurrentPublished = Observe();
            var warmDo = await QueryAsync(Request(nextId++, true), concurrentClient!);
            var warmPlain = await QueryAsync(Request(nextId++));
            var concurrentWarmPeer = new List<PeerQuery>();
            await CollectForAsync(concurrentWarmPeer, quietMs);
            Console.WriteLine(JsonSerializer.Serialize(new {
                @case = spec.GetProperty("case").GetString(), first = concurrentFirst,
                second, published = concurrentPublished,
                warm_do = warmDo, warm_plain = warmPlain,
                first_peer = new[] { concurrentFirstPeer, plainPeer },
                while_held_peer = whileHeld, warm_peer = concurrentWarmPeer,
            }));
            await server.StopAsync();
            if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
                throw new InvalidOperationException("Excluded advisory dependency loaded");
            return;
        }

        if (fallback)
        {
            var lookup = QueryAsync(Request(nextId++));
            var fallbackFirstPeer = RecordPeer(await upstream.ReceiveAsync(timeout.Token));
            if (lookup.IsCompleted)
                throw new InvalidDataException("Client replied before EDNS timeout control");
            var plainPacket = await upstream.ReceiveAsync(timeout.Token);
            var plainPeer = RecordPeer(plainPacket);
            await SendAnswerAsync(plainPacket);
            var fallbackFirst = await lookup;
            var fallbackPublished = Observe();
            var fallbackNext = await QueryAsync(Request(nextId++));
            var fallbackWarmPeer = new List<PeerQuery>();
            await CollectForAsync(fallbackWarmPeer, quietMs);
            Console.WriteLine(JsonSerializer.Serialize(new {
                @case = spec.GetProperty("case").GetString(),
                first = fallbackFirst, published = fallbackPublished, next = fallbackNext,
                first_peer = new[] { fallbackFirstPeer, plainPeer }, warm_peer = fallbackWarmPeer,
            }));
            await server.StopAsync();
            if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
                throw new InvalidOperationException("Excluded advisory dependency loaded");
            return;
        }

        var firstPeer = new List<PeerQuery>();
        var first = await ProbeWithoutAnswerAsync(firstPeer);
        var published = Observe();
        var warmPeer = new List<PeerQuery>();
        var next = await ProbeWithoutAnswerAsync(warmPeer);
        await CollectForAsync(warmPeer, quietMs);
        await Task.Delay(spec.GetProperty("delay_before_ms").GetInt32(), timeout.Token);

        var recovery = QueryAsync(Request(nextId++));
        var packet = await upstream.ReceiveAsync(timeout.Token);
        var recoveryPeer = RecordPeer(packet);
        await SendAnswerAsync(packet);
        var afterExpiry = await recovery;
        var latePeer = new List<PeerQuery>();
        await CollectForAsync(latePeer, quietMs);
        Console.WriteLine(JsonSerializer.Serialize(new {
            @case = spec.GetProperty("case").GetString(), first, published, next,
            after_expiry = afterExpiry, first_peer = firstPeer, warm_peer = warmPeer,
            recovery_peer = recoveryPeer, late_peer = latePeer,
        }));
        await server.StopAsync();
        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");

        DnsDatagram Request(ushort id, bool dnssecOk = false) => new(id, false, DnsOpcode.StandardQuery, false,
            false, true, false, false, false, DnsResponseCode.NoError, [question], udpPayloadSize: limit,
            ednsFlags: dnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None);

        async Task<Exchange> QueryAsync(DnsDatagram request, UdpClient? sender = null)
        {
            sender ??= client;
            var sent = Wire(request);
            long start = Stopwatch.GetTimestamp();
            await sender.SendAsync(sent, timeout.Token);
            var response = await sender.ReceiveAsync(timeout.Token);
            int elapsed = (int)Stopwatch.GetElapsedTime(start).TotalMilliseconds;
            var reply = Read(response.Buffer);
            if (!response.RemoteEndPoint.Equals(endpoint) || !reply.IsResponse ||
                reply.Identifier != request.Identifier || !reply.Question.Single().Equals(question))
                throw new InvalidDataException("Uncorrelated timeout trial client response");
            return new Exchange(Hex(sent), Hex(response.Buffer), elapsed);
        }

        async Task<Exchange> ProbeWithoutAnswerAsync(List<PeerQuery> peers)
        {
            var result = QueryAsync(Request(nextId++));
            while (!result.IsCompleted)
                await CollectForAsync(peers, 100);
            return await result;
        }

        async Task CollectForAsync(List<PeerQuery> peers, int milliseconds)
        {
            using var window = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            window.CancelAfter(milliseconds);
            try
            {
                while (true)
                    peers.Add(RecordPeer(await upstream.ReceiveAsync(window.Token)));
            }
            catch (OperationCanceledException) when (window.IsCancellationRequested && !timeout.IsCancellationRequested)
            {
            }
        }

        PeerQuery RecordPeer(UdpReceiveResult packet)
        {
            var request = Read(packet.Buffer);
            if (!packet.RemoteEndPoint.Address.Equals(IPAddress.Loopback) || request.IsResponse ||
                !request.RecursionDesired || request.CheckingDisabled || request.DnssecOk ||
                !request.Question.Single().Equals(question))
                throw new InvalidDataException("Unexpected timeout trial upstream request");
            return new PeerQuery(packet.RemoteEndPoint.Address.ToString(),
                packet.RemoteEndPoint.Port, Hex(packet.Buffer));
        }

        async Task SendAnswerAsync(UdpReceiveResult packet)
        {
            var query = Read(packet.Buffer);
            var answer = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN,
                spec.GetProperty("refresh_ttl").GetUInt32(), new DnsARecordData(address));
            var response = new DnsDatagram(query.Identifier, true, DnsOpcode.StandardQuery, false,
                false, true, true, false, false, DnsResponseCode.NoError, query.Question,
                [answer], udpPayloadSize: limit);
            await upstream.SendAsync(Wire(response), packet.RemoteEndPoint, timeout.Token);
        }

        object? Observe()
        {
            var reply = server.CacheZoneManager.Query(Request(0), false);
            if (reply is null)
                return null;
            return new {
                rcode = (int)reply.RCODE,
                records = reply.Answer.Concat(reply.Authority).Select(record => new {
                    type = (int)record.Type, ttl = record.TTL,
                }).ToArray(),
                ede = reply.EDNS?.Options.Select(option => option.Data)
                    .OfType<TechnitiumLibrary.Net.Dns.EDnsOptions.EDnsExtendedDnsErrorOptionData>()
                    .Select(error => (int)error.InfoCode).ToArray() ?? [],
            };
        }
    }

    private static byte[] Wire(DnsDatagram packet)
    {
        using var buffer = new MemoryStream();
        packet.WriteTo(buffer);
        return buffer.ToArray();
    }

    private static DnsDatagram Read(byte[] data)
    {
        using var buffer = new MemoryStream(data);
        var packet = DnsDatagram.ReadFrom(buffer);
        if (buffer.Position != buffer.Length)
            throw new InvalidDataException("Unconsumed timeout trial DNS packet bytes");
        return packet;
    }

    private static string Hex(byte[] data) => Convert.ToHexStringLower(data);
    private sealed record Exchange(string query_hex, string response_hex, int elapsed_ms);
    private sealed record PeerQuery(string source, int source_port, string query_hex);
}
