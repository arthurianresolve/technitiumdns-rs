using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverSignedStale
{
    public static void Configure(DnsServer server, JsonElement spec)
    {
        server.ServeStale = true;
        server.ServeStaleMaxWaitTime = spec.GetProperty("refresh_wait_ms").GetInt32();
        server.ClientTimeout = spec.GetProperty("client_timeout_ms").GetInt32();
        server.ForwarderTimeout = spec.GetProperty("forwarder_timeout_ms").GetInt32();
        server.CacheZoneManager.MinimumRecordTtl = 0;
        server.CacheZoneManager.ServeStaleTtl = spec.GetProperty("stale_window").GetUInt32();
        server.CacheZoneManager.ServeStaleAnswerTtl = spec.GetProperty("stale_answer_ttl").GetUInt32();
        server.CacheZoneManager.ServeStaleResetTtl = spec.GetProperty("expiry_reset_ttl").GetUInt32();
    }

    public static async Task<object> CaptureAsync(JsonElement spec, JsonElement trial, DnsServer server,
        DnsQuestionRecord question, UdpClient client, IPEndPoint endpoint, string config, string peerTrace,
        CancellationToken token)
    {
        var cache = server.CacheZoneManager;
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        int observationMs = spec.GetProperty("observation_ms").GetInt32();
        var replies = new List<object>();
        var cacheQuery = Request(0);

        await ObserveAsync(0);
        var primed = Snapshot(cache.Query(cacheQuery), question.Type);
        await WaitUntilAsync(() => cache.Query(cacheQuery) is null);
        var expired = Snapshot(cache.Query(cacheQuery, serveStale: true), question.Type);
        if (spec.TryGetProperty("wait_before_refresh_ms", out var waitBeforeRefresh))
            await Task.Delay(waitBeforeRefresh.GetInt32(), token);

        long start = Stopwatch.GetTimestamp();
        long firstQueryUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var waiting = ExchangeAsync(1);
        await WaitUntilAsync(() => File.Exists(Path.Combine(config, "refresh-held")));
        if (waiting.IsCompleted)
            throw new InvalidDataException("Signed stale reply completed before its refresh reached the peer");

        var release = Path.Combine(config, "release-refresh");
        bool replyBeforeRelease = trial.GetProperty("release").GetString() switch {
            "after_stale" => true,
            "on_request" => false,
            "after_probe" => await ProbeAsync(),
            _ => throw new InvalidDataException("Unknown signed stale peer release phase"),
        };
        if (!replyBeforeRelease || trial.GetProperty("release").GetString() == "after_probe")
            File.WriteAllBytes(release, []);
        var first = await waiting;
        var elapsed = (int)Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        replies.Add(first.Observe("first", PeerQueries()));
        if (replyBeforeRelease)
            File.WriteAllBytes(release, []);

        DnsDatagram? cacheReply = null;
        await WaitUntilAsync(() => (cacheReply = cache.Query(cacheQuery)) is not null);
        var published = Snapshot(cacheReply, question.Type);
        await ObserveAsync(2);
        await ObserveAsync(3);

        return new { primed, expired, published, replies, reply_before_release = replyBeforeRelease,
            elapsed_ms = elapsed, first_query_unix = firstQueryUnix };

        async Task<bool> ProbeAsync()
        {
            await Task.Delay(spec.GetProperty("probe_after_ms").GetInt32(), token);
            return waiting.IsCompletedSuccessfully;
        }

        int PeerQueries() => File.ReadLines(peerTrace).Count();

        DnsDatagram Request(ushort id, bool cd = false) => new(id, false, DnsOpcode.StandardQuery, false, false, true,
            false, false, cd, DnsResponseCode.NoError, [question], udpPayloadSize: server.UdpPayloadSize,
            ednsFlags: EDnsHeaderFlags.DNSSEC_OK);

        Task<ValidationExchange> ExchangeAsync(int index) => ValidationExchange.QueryAsync(client, endpoint,
            Request(checked((ushort)(firstId + index)), spec.GetProperty("queries")[index].GetProperty("cd").GetBoolean()), token);

        async Task ObserveAsync(int index)
        {
            var exchange = await ExchangeAsync(index);
            await Task.Delay(observationMs, token);
            replies.Add(exchange.Observe(spec.GetProperty("queries")[index].GetProperty("phase").GetString()!, PeerQueries()));
        }

        async Task WaitUntilAsync(Func<bool> ready)
        {
            while (!ready())
                await Task.Delay(10, token);
        }
    }

    private static object Snapshot(DnsDatagram? reply, DnsResourceRecordType recordType)
    {
        var address = reply?.Answer.SingleOrDefault(record => record.Type == recordType)
            ?? throw new InvalidDataException("Signed stale cache observer found no address record");
        string value = recordType switch {
            DnsResourceRecordType.A => ((DnsARecordData)address.RDATA).Address.ToString(),
            DnsResourceRecordType.AAAA => ((DnsAAAARecordData)address.RDATA).Address.ToString(),
            _ => throw new InvalidDataException("Unsupported signed stale record type"),
        };
        return new { address = value, ttl = address.TTL,
            original_ttl = address.OriginalTtlValue, proof = address.DnssecStatus.ToString(), stale = address.IsStale,
            expiry_reset = address.WasExpiryReset, ad = reply!.AuthenticData };
    }
}
