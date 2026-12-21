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

internal static class ResolverStale
{
    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies, bool failure = false, bool zeroTtl = false)
    {
        string name = spec.GetProperty("name").GetString()!;
        string zone = spec.GetProperty("negative_zone").GetString()!;
        var oldAddress = IPAddress.Parse(spec.GetProperty("old_address").GetString()!);
        var newAddress = IPAddress.Parse(spec.GetProperty("new_address").GetString()!);
        uint primeTtl = spec.GetProperty("prime_ttl").GetUInt32();
        uint refreshTtl = spec.GetProperty("refresh_ttl").GetUInt32();
        int waitMs = spec.GetProperty("refresh_wait_ms").GetInt32();
        int quietMs = spec.GetProperty("quiet_window_ms").GetInt32();
        ushort limit = spec.GetProperty("udp_limit").GetUInt16();
        ushort nextId = spec.GetProperty("first_id").GetUInt16();
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using var upstream = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var peerEndpoint = (IPEndPoint)upstream.Client.LocalEndPoint!;
        var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
        client.Connect(endpoint);

        await using var log = new LogManager(true, config);
        await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.DnssecValidation = false;
        server.ServeStale = !failure;
        server.ServeStaleMaxWaitTime = waitMs;
        server.ClientTimeout = spec.GetProperty("client_timeout_ms").GetInt32();
        server.ForwarderTimeout = spec.GetProperty("forwarder_timeout_ms").GetInt32();
        server.ForwarderRetries = 1;
        server.UdpPayloadSize = limit;
        server.Forwarders = [new NameServerAddress(peerEndpoint)];
        var cache = server.CacheZoneManager;
        cache.MinimumRecordTtl = 0;
        if (spec.TryGetProperty("failure_ttl", out var failureTtl))
            cache.FailureRecordTtl = failureTtl.GetUInt32();
        cache.ServeStaleAnswerTtl = spec.GetProperty("stale_answer_ttl").GetUInt32();
        cache.ServeStaleResetTtl = spec.GetProperty("expiry_reset_ttl").GetUInt32();
        await server.StartAsync(true);

        if (failure)
            Console.WriteLine(JsonSerializer.Serialize(new {
                process = Environment.ProcessId, runtime = Environment.Version.ToString(),
                culture = CultureInfo.CurrentCulture.Name, assemblies, quiet_window_ms = quietMs,
                upstream_port = peerEndpoint.Port,
            }));
        else if (zeroTtl)
            Console.WriteLine(JsonSerializer.Serialize(new {
                process = Environment.ProcessId, runtime = Environment.Version.ToString(),
                culture = CultureInfo.CurrentCulture.Name, assemblies, quiet_window_ms = quietMs,
                path = "DnsServer UDP/Forwarder", case_id = "S05-CACHE-ADMISSION-002",
            }));
        else
            Console.WriteLine(JsonSerializer.Serialize(new {
                process = Environment.ProcessId, runtime = Environment.Version.ToString(),
                culture = CultureInfo.CurrentCulture.Name, assemblies, quiet_window_ms = quietMs,
            }));
        foreach (var scenario in spec.GetProperty("scenarios").EnumerateArray())
        {
            cache.Flush();
            bool shortWindow = scenario.TryGetProperty("short_window", out var shortValue) && shortValue.GetBoolean();
            cache.ServeStaleTtl = spec.GetProperty(shortWindow ? "short_stale_window" : "stale_window").GetUInt32();
            string primeKind = scenario.GetProperty("prime").GetString()!;
            string refreshKind = scenario.GetProperty("refresh").GetString()!;
            string release = scenario.GetProperty("release").GetString()!;
            var peer = new List<object>();
            var cacheQuery = Request(0);
            Exchange? prime = null;
            CacheSnapshot? primed = null;
            CacheSnapshot? expired = null;
            if (primeKind != "none")
            {
                var primeReply = QueryAsync();
                await RespondAsync(await upstream.ReceiveAsync(timeout.Token), primeKind, oldAddress, primeTtl, 1, peer);
                prime = await primeReply;
                primed = Observe(cacheQuery, false) ?? throw new InvalidDataException("Prime did not enter the fresh cache");
                await WaitUntilAsync(() => Observe(cacheQuery, false) is null);
                expired = Observe(cacheQuery, true) ?? throw new InvalidDataException("Expired entry is missing during the stale window");
                if (shortWindow)
                    await WaitUntilAsync(() => Observe(cacheQuery, true) is null);
            }
            var before = Observe(cacheQuery, true);

            var refresh = QueryAsync();
            var held = await upstream.ReceiveAsync(timeout.Token);
            if (refresh.IsCompleted)
                throw new InvalidDataException("Client reply completed before the peer refresh was observed");
            Exchange? stale = null;
            CacheSnapshot? atHold = null;
            CacheSnapshot? atRelease = null;
            if (release == "after_stale")
                stale = await refresh;
            else if (release == "after_stale_expiry")
            {
                atHold = Observe(cacheQuery, true);
                if (atHold is null)
                    throw new InvalidDataException("Stale answer was unavailable at refresh start");
                await WaitUntilAsync(() => (atRelease = Observe(cacheQuery, true)) is null);
                if (refresh.IsCompleted)
                    throw new InvalidDataException("Client completed before eligibility expired");
            }
            else if (release == "after_wait")
            {
                if (await Task.WhenAny(refresh, Task.Delay(waitMs + 100, timeout.Token)) == refresh)
                    throw new InvalidDataException("Client received a reply while the peer was held without stale data");
                timeout.Token.ThrowIfCancellationRequested();
            }
            else if (release != "on_request")
                throw new InvalidDataException("Unknown peer release phase");

            bool replyBeforeRelease = refresh.IsCompleted;
            await RespondAsync(held, refreshKind, newAddress, refreshTtl, 2, peer);
            var first = stale ?? await refresh;
            if (release == "after_stale_expiry")
            {
                var after = Observe(cacheQuery, false);
                var afterStale = Observe(cacheQuery, true);
                var records = new List<DnsResourceRecord>();
                cache.ListAllRecords(name, records);
                var entries = records.Select(record => new {
                    kind = (record.RDATA as DnsCache.DnsSpecialCacheRecordData)?.Type.ToString(),
                    original_ttl = record.OriginalTtlValue, reset = record.WasExpiryReset,
                }).ToArray();
                var repeat = await QueryAsync();
                await AssertQuietAsync();
                await WaitUntilAsync(() => Observe(cacheQuery, false) is null);
                var recovering = QueryAsync();
                await RespondAsync(await upstream.ReceiveAsync(timeout.Token), "positive",
                    newAddress, refreshTtl, 3, peer);
                var recovered = await recovering;
                var warm = await QueryAsync();
                await AssertQuietAsync();
                Console.WriteLine(JsonSerializer.Serialize(new {
                    @case = scenario.GetProperty("case").GetString(), prime, primed, before,
                    at_hold = atHold, at_release = atRelease, reply_before_release = replyBeforeRelease,
                    first, after, after_stale = afterStale, entries, repeat, recovered, warm, peer,
                    peer_port = peerEndpoint.Port, failure_ttl = cache.FailureRecordTtl,
                }));
                continue;
            }
            if (zeroTtl)
            {
                var publishedZero = Observe(cacheQuery, false);
                var staleZero = Observe(cacheQuery, true);
                var nextLookup = QueryAsync();
                using var observe = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
                observe.CancelAfter(quietMs);
                int nextPeerQueries = 0;
                try
                {
                    var followup = await upstream.ReceiveAsync(observe.Token);
                    nextPeerQueries++;
                    var thirdAddress = IPAddress.Parse(spec.GetProperty("third_address").GetString()!);
                    await RespondAsync(followup, "positive", thirdAddress,
                        spec.GetProperty("next_ttl").GetUInt32(), 3, peer);
                }
                catch (OperationCanceledException) when (!timeout.IsCancellationRequested && observe.IsCancellationRequested)
                {
                }
                var nextZero = await nextLookup;
                await AssertQuietAsync();
                Console.WriteLine(JsonSerializer.Serialize(new {
                    @case = scenario.GetProperty("case").GetString(), scenario = scenario.GetProperty("name").GetString(),
                    prime, primed, expired, before, first, published = publishedZero,
                    stale_after_refresh = staleZero, next = nextZero, peer, reply_before_release = replyBeforeRelease,
                    next_peer_queries = nextPeerQueries,
                }));
                continue;
            }
            await WaitUntilAsync(() => Observe(cacheQuery, false) is not null);
            var published = Observe(cacheQuery, false);
            var next = await QueryAsync();
            await AssertQuietAsync();
            Exchange? afterExpiry = null;
            if (failure)
            {
                await Task.Delay(spec.GetProperty("delay_before_ms").GetInt32(), timeout.Token);
                var lookup = QueryAsync();
                var later = await upstream.ReceiveAsync(timeout.Token);
                await RespondAsync(later, "positive", newAddress, refreshTtl, 3, peer);
                afterExpiry = await lookup;
                await AssertQuietAsync();
            }
            if (failure)
                Console.WriteLine(JsonSerializer.Serialize(new {
                    @case = scenario.GetProperty("case").GetString(), scenario = scenario.GetProperty("name").GetString(),
                    prime, primed, expired, before, first, published, next, after_expiry = afterExpiry,
                    peer, reply_before_release = replyBeforeRelease, next_peer_queries = 0,
                }));
            else
                Console.WriteLine(JsonSerializer.Serialize(new {
                    @case = scenario.GetProperty("case").GetString(), scenario = scenario.GetProperty("name").GetString(),
                    prime, primed, expired, before, first, published, next, peer, reply_before_release = replyBeforeRelease,
                    next_peer_queries = 0,
                }));
        }
        await server.StopAsync();
        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");

        DnsDatagram Request(ushort id) => new(id, false, DnsOpcode.StandardQuery, false, false, true, false,
            false, false, DnsResponseCode.NoError, [question], udpPayloadSize: limit,
            ednsFlags: spec.TryGetProperty("dnssec_ok", out var flag) && flag.GetBoolean()
                ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None);

        async Task<Exchange> QueryAsync()
        {
            var request = Request(nextId++);
            var sent = Wire(request);
            long start = Stopwatch.GetTimestamp();
            await client.SendAsync(sent, timeout.Token);
            var response = await client.ReceiveAsync(timeout.Token);
            var elapsed = (int)Stopwatch.GetElapsedTime(start).TotalMilliseconds;
            var reply = Read(response.Buffer);
            if (!response.RemoteEndPoint.Equals(endpoint) || reply.Identifier != request.Identifier ||
                !reply.IsResponse || !reply.Question.Single().Equals(question))
                throw new InvalidDataException("Uncorrelated stale trial client reply");
            return new Exchange(Hex(sent), Hex(response.Buffer), elapsed);
        }

        async Task RespondAsync(UdpReceiveResult packet, string kind, IPAddress address, uint ttl, uint serial, List<object> peer)
        {
            var request = Read(packet.Buffer);
            if (!packet.RemoteEndPoint.Address.Equals(IPAddress.Loopback) || request.IsResponse || !request.RecursionDesired ||
                request.DnssecOk || request.CheckingDisabled || !request.Question.Single().Equals(question))
                throw new InvalidDataException("Unexpected stale trial peer request");
            var code = kind switch {
                "positive" or "nodata" => DnsResponseCode.NoError,
                "nxdomain" => DnsResponseCode.NxDomain,
                "servfail" => DnsResponseCode.ServerFailure,
                _ => throw new InvalidDataException("Unknown peer response kind"),
            };
            DnsResourceRecord[] answers = kind == "positive"
                ? [new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, ttl, new DnsARecordData(address))] : [];
            DnsResourceRecord[] authority = kind is "nxdomain" or "nodata"
                ? [new DnsResourceRecord(zone, DnsResourceRecordType.SOA, DnsClass.IN, ttl,
                    new DnsSOARecordData($"ns.{zone}", $"hostmaster.{zone}", serial, 60, 60, 600, ttl))] : [];
            var response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery, false, false, true, true,
                false, false, code, request.Question, answers, authority, udpPayloadSize: limit);
            var bytes = Wire(response);
            await upstream.SendAsync(bytes, packet.RemoteEndPoint, timeout.Token);
            peer.Add(new { source = packet.RemoteEndPoint.Address.ToString(),
                query_hex = Hex(packet.Buffer), response_hex = Hex(bytes) });
        }

        CacheSnapshot? Observe(DnsDatagram request, bool serveStale)
        {
            var reply = cache.Query(request, serveStale);
            if (reply is null)
                return null;
            var data = reply.Answer.Concat(reply.Authority).Select(record => new CacheRecord(
                (int)record.Type, record.TTL, record.OriginalTtlValue, record.IsStale, record.WasExpiryReset,
                (record.RDATA as DnsARecordData)?.Address.ToString(), (record.RDATA as DnsSOARecordData)?.Serial,
                record.DnssecStatus.ToString())).ToArray();
            var ede = reply.EDNS?.Options.Select(option => option.Data).OfType<EDnsExtendedDnsErrorOptionData>()
                .Select(error => (int)error.InfoCode).ToArray() ?? [];
            return new CacheSnapshot((int)reply.RCODE, data, ede);
        }

        async Task WaitUntilAsync(Func<bool> ready)
        {
            long start = Stopwatch.GetTimestamp();
            while (!ready())
            {
                if (Stopwatch.GetElapsedTime(start) > TimeSpan.FromSeconds(3))
                    throw new InvalidDataException("Expected stale trial cache transition did not occur");
                await Task.Delay(10, timeout.Token);
            }
        }

        async Task AssertQuietAsync()
        {
            using var quiet = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            quiet.CancelAfter(quietMs);
            try
            {
                await upstream.ReceiveAsync(quiet.Token);
                throw new InvalidDataException("Unexpected peer request during the warm observation window");
            }
            catch (OperationCanceledException) when (!timeout.IsCancellationRequested && quiet.IsCancellationRequested)
            {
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
            throw new InvalidDataException("Unconsumed stale trial DNS packet bytes");
        return packet;
    }

    private sealed record Exchange(string query_hex, string response_hex, int elapsed_ms);
    private sealed record CacheSnapshot(int rcode, CacheRecord[] records, int[] ede);
    private sealed record CacheRecord(int type, uint ttl, uint original_ttl, bool stale, bool expiry_reset,
        string? address, uint? serial, string proof);
}
