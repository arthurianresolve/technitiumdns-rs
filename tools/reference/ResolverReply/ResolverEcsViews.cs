using System.Globalization;
using System.Net;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverEcsViews
{
    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies)
    {
        string name = spec.GetProperty("name").GetString()!;
        uint ttl = spec.GetProperty("ttl").GetUInt32();
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        await using var log = new LogManager(true, config);
        await using var server = new DnsServer(config, config, new IPEndPoint(IPAddress.Loopback, 0), log,
            "fixture.example");
        server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        var cache = server.CacheZoneManager;
        cache.MinimumRecordTtl = 0;
        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = CultureInfo.CurrentCulture.Name, assemblies,
            path = "CacheZoneManager.CacheResponse/Query shadow ECS", case_id = spec.GetProperty("case").GetString(),
        }));

        cache.Flush();
        foreach (var prime in spec.GetProperty("prime").EnumerateArray())
        {
            var marker = new NetworkAddress(IPAddress.Parse(prime.GetProperty("marker").GetString()!),
                prime.GetProperty("prefix").GetByte());
            var answer = IPAddress.Parse(prime.GetProperty("answer").GetString()!);
            var response = new DnsDatagram(firstId, true, DnsOpcode.StandardQuery,
                false, false, true, true, false, false, DnsResponseCode.NoError, [question],
                [new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, ttl,
                    new DnsARecordData(answer))]);
            response.SetShadowEDnsClientSubnetOption(marker, true);
            if (response.GetEDnsClientSubnetOption(true) is not null ||
                response.GetEDnsClientSubnetOption()?.AdvancedForwardingClientSubnet is not true)
                throw new InvalidDataException("ECS view prime leaked a private marker into public EDNS");
            cache.CacheResponse(response);
        }

        var stored = new List<DnsResourceRecord>();
        cache.ListAllRecords(name, stored);
        var entries = stored.Where(record => record.Type == DnsResourceRecordType.A)
            .Select(record => new {
                marker = record.Tag?.GetType().GetProperty("EDnsClientSubnet")?.GetValue(record.Tag)?.ToString(),
                address = (record.RDATA as DnsARecordData)?.Address.ToString(),
                expired = record.IsExpired(false),
            }).OrderBy(record => record.marker, StringComparer.Ordinal).ToArray();
        if (entries.Length != spec.GetProperty("prime").GetArrayLength())
            throw new InvalidDataException("ECS view cache did not retain both primed entries");

        int index = 0;
        foreach (var query in spec.GetProperty("queries").EnumerateArray())
        {
            var request = new DnsDatagram((ushort)(firstId + index), false,
                DnsOpcode.StandardQuery, false, false, true, false, false, false,
                DnsResponseCode.NoError, [question]);
            string? markerText = query.GetProperty("marker").GetString();
            if (markerText is not null)
                request.SetShadowEDnsClientSubnetOption(new NetworkAddress(IPAddress.Parse(markerText),
                    query.GetProperty("prefix").GetByte()), true);
            if (request.GetEDnsClientSubnetOption(true) is not null)
                throw new InvalidDataException("ECS view query exposed its shadow marker as public ECS");
            var shadow = request.GetEDnsClientSubnetOption();
            if ((markerText is not null) != (shadow?.AdvancedForwardingClientSubnet is true))
                throw new InvalidDataException("ECS view query shadow flag differs");
            var reply = cache.Query(request);
            var selected = reply?.Answer.SingleOrDefault(record => record.Type == DnsResourceRecordType.A);
            Console.WriteLine(JsonSerializer.Serialize(new {
                id = query.GetProperty("id").GetString(), query_id = request.Identifier,
                shadow_marker = shadow?.Address.ToString(), shadow_prefix = shadow?.SourcePrefixLength,
                shadow_advanced = shadow?.AdvancedForwardingClientSubnet ?? false,
                request_public_ecs = request.GetEDnsClientSubnetOption(true)?.ToString(),
                entries,
                selected_address = (selected?.RDATA as DnsARecordData)?.Address.ToString(),
                selected_ttl = selected?.TTL,
                response_public_ecs = reply?.GetEDnsClientSubnetOption(true)?.ToString(),
            }));
            index++;
        }
        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");
    }
}
