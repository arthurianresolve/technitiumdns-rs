using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverStaleReferral
{
    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies)
    {
        string name = spec.GetProperty("name").GetString()!;
        string zone = spec.GetProperty("zone").GetString()!;
        string nameServer = spec.GetProperty("name_server").GetString()!;
        var oldAddress = IPAddress.Parse(spec.GetProperty("old_address").GetString()!);
        uint primeTtl = spec.GetProperty("prime_ttl").GetUInt32();
        uint referralTtl = spec.GetProperty("referral_ttl").GetUInt32();
        int postFirstMs = spec.GetProperty("post_first_window_ms").GetInt32();
        int quietMs = spec.GetProperty("quiet_window_ms").GetInt32();
        ushort limit = spec.GetProperty("udp_limit").GetUInt16();
        ushort nextId = spec.GetProperty("first_id").GetUInt16();
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using var upstream = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        client.Connect(endpoint);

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
            culture = CultureInfo.CurrentCulture.Name, assemblies,
            case_id = spec.GetProperty("case").GetString(),
            scenario = spec.GetProperty("scenario").GetString(),
            path = "DnsServer UDP/Forwarder/CacheZoneManager",
        }));

        var peer = new List<object>();
        var cacheRequest = Request(0);
        var primeTask = QueryAsync();
        await RespondAsync(await upstream.ReceiveAsync(timeout.Token), "positive", peer, "prime");
        var prime = await primeTask;
        var fresh = Observe(false) ?? throw new InvalidDataException("Referral prime did not enter the fresh cache");
        await WaitUntilAsync(() => Observe(false) is null);
        var expired = Observe(true) ?? throw new InvalidDataException("Referral prime vanished before stale refresh");

        var refreshTask = QueryAsync();
        var refreshPacket = await upstream.ReceiveAsync(timeout.Token);
        if (refreshTask.IsCompleted)
            throw new InvalidDataException("Referral refresh client completed before peer observation");
        await RespondAsync(refreshPacket, "referral", peer, "refresh");
        var first = await refreshTask;
        var afterFirst = Observe(true);
        int afterFirstPeerCount = peer.Count;
        await DrainAsync(postFirstMs, "after_first", peer);
        var afterWorker = Observe(true);

        var nextTask = QueryAsync();
        var next = await nextTask;
        var afterNext = Observe(true);
        int beforeQuiet = peer.Count;
        await DrainAsync(quietMs, "after_next", peer);
        Console.WriteLine(JsonSerializer.Serialize(new {
            prime, fresh, expired, first, after_first = afterFirst,
            after_worker = afterWorker, next, after_next = afterNext,
            peer, peer_at_first = afterFirstPeerCount,
            peer_in_quiet_window = peer.Count - beforeQuiet,
        }));
        await server.StopAsync();
        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");

        DnsDatagram Request(ushort id) => new(id, false, DnsOpcode.StandardQuery, false, false,
            true, false, false, false, DnsResponseCode.NoError, [question], udpPayloadSize: limit);

        async Task<Exchange> QueryAsync()
        {
            var request = Request(nextId++);
            var sent = Wire(request);
            long start = Stopwatch.GetTimestamp();
            await client.SendAsync(sent, timeout.Token);
            var response = await client.ReceiveAsync(timeout.Token);
            var reply = Read(response.Buffer);
            if (!response.RemoteEndPoint.Equals(endpoint) || reply.Identifier != request.Identifier ||
                !reply.IsResponse || !reply.Question.Single().Equals(question))
                throw new InvalidDataException("Uncorrelated referral trial client reply");
            return new Exchange(Hex(sent), Hex(response.Buffer),
                (int)Stopwatch.GetElapsedTime(start).TotalMilliseconds);
        }

        async Task RespondAsync(UdpReceiveResult packet, string kind, List<object> trace, string phase)
        {
            var request = Read(packet.Buffer);
            if (!packet.RemoteEndPoint.Address.Equals(IPAddress.Loopback) || request.IsResponse ||
                request.Question.Count != 1)
                throw new InvalidDataException("Unexpected referral trial peer request");
            DnsResourceRecord[] answers = kind == "positive"
                ? [new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, primeTtl,
                    new DnsARecordData(oldAddress))] : [];
            DnsResourceRecord[] authority = kind == "referral"
                ? [new DnsResourceRecord(zone, DnsResourceRecordType.NS, DnsClass.IN, referralTtl,
                    new DnsNSRecordData(nameServer))] : [];
            var code = kind == "servfail" ? DnsResponseCode.ServerFailure : DnsResponseCode.NoError;
            var response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery,
                false, false, request.RecursionDesired, true, false, false, code, request.Question,
                answers, authority, udpPayloadSize: limit);
            var bytes = Wire(response);
            await upstream.SendAsync(bytes, packet.RemoteEndPoint, timeout.Token);
            trace.Add(new {
                phase, kind, source = packet.RemoteEndPoint.ToString(),
                qname = request.Question[0].Name, qtype = (int)request.Question[0].Type,
                query_hex = Hex(packet.Buffer), response_hex = Hex(bytes),
            });
        }

        async Task DrainAsync(int milliseconds, string phase, List<object> trace)
        {
            long start = Stopwatch.GetTimestamp();
            while (true)
            {
                int remaining = milliseconds - (int)Stopwatch.GetElapsedTime(start).TotalMilliseconds;
                if (remaining <= 0)
                    return;
                using var quiet = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
                quiet.CancelAfter(remaining);
                UdpReceiveResult packet;
                try
                {
                    packet = await upstream.ReceiveAsync(quiet.Token);
                }
                catch (OperationCanceledException) when (!timeout.IsCancellationRequested && quiet.IsCancellationRequested)
                {
                    return;
                }
                if (trace.Count >= 12)
                    throw new InvalidDataException("Referral trial peer work exceeded bound");
                await RespondAsync(packet, "servfail", trace, phase);
            }
        }

        CacheSnapshot? Observe(bool serveStale)
        {
            var response = cache.Query(cacheRequest, serveStale);
            if (response is null)
                return null;
            var records = response.Answer.Concat(response.Authority).Select(record => new CacheRecord(
                (int)record.Type, record.TTL, record.OriginalTtlValue, record.IsStale,
                record.WasExpiryReset, record.RDATA.ToString(), record.DnssecStatus.ToString())).ToArray();
            var ede = response.EDNS?.Options.Select(option => option.Data)
                .OfType<EDnsExtendedDnsErrorOptionData>()
                .Select(error => new { code = (int)error.InfoCode, text = error.ExtraText ?? "" }).ToArray();
            return new CacheSnapshot((int)response.RCODE, records, ede);
        }

        async Task WaitUntilAsync(Func<bool> ready)
        {
            long start = Stopwatch.GetTimestamp();
            while (!ready())
            {
                if (Stopwatch.GetElapsedTime(start) > TimeSpan.FromSeconds(3))
                    throw new InvalidDataException("Referral trial cache did not expire");
                await Task.Delay(10, timeout.Token);
            }
        }
    }

    private static string Hex(byte[] data) => Convert.ToHexStringLower(data);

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
            throw new InvalidDataException("Unconsumed referral trial DNS packet bytes");
        return packet;
    }

    private sealed record Exchange(string query_hex, string response_hex, int elapsed_ms);
    private sealed record CacheSnapshot(int rcode, CacheRecord[] records, object? ede);
    private sealed record CacheRecord(int type, uint ttl, uint original_ttl, bool stale,
        bool expiry_reset, string data, string proof);
}
