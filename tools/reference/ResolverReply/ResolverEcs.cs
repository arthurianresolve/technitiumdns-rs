using System.Net;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverEcs
{
    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies)
    {
        string name = spec.GetProperty("name").GetString()!;
        uint ttl = spec.GetProperty("ttl").GetUInt32();
        ushort udpLimit = spec.GetProperty("udp_limit").GetUInt16();
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        await using var log = new LogManager(true, config);
        await using var server = new DnsServer(config, config, new IPEndPoint(IPAddress.Loopback, 0), log, "fixture.example");
        server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        var cache = server.CacheZoneManager;
        cache.MinimumRecordTtl = 0;
        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = CultureInfo.CurrentCulture.Name, assemblies,
            path = "CacheZoneManager.CacheResponse/Query", case_id = spec.GetProperty("case").GetString(),
        }));

        int index = 0;
        foreach (var scenario in spec.GetProperty("scenarios").EnumerateArray())
        {
            cache.Flush();
            if (cache.Query(Request(0, IPAddress.Parse("198.51.100.8"), 24)) is not null)
                throw new InvalidDataException("ECS cache did not flush between scenarios");
            foreach (var entry in scenario.GetProperty("entries").EnumerateArray())
            {
                var address = IPAddress.Parse(entry.GetProperty("address").GetString()!);
                byte source = entry.GetProperty("source").GetByte();
                byte scope = entry.GetProperty("scope").GetByte();
                var answer = IPAddress.Parse(entry.GetProperty("answer").GetString()!);
                var response = new DnsDatagram((ushort)(firstId + index), true, DnsOpcode.StandardQuery,
                    false, false, true, true, false, false, DnsResponseCode.NoError, [question],
                    [new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, ttl, new DnsARecordData(answer))],
                    udpPayloadSize: udpLimit, options: EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(source, scope, address));
                cache.CacheResponse(response);
            }
            var stored = new List<DnsResourceRecord>();
            cache.ListAllRecords(name, stored);
            var entries = stored.Where(record => record.Type == DnsResourceRecordType.A)
                .Select(record => new {
                    scope = record.Tag?.GetType().GetProperty("EDnsClientSubnet")?.GetValue(record.Tag)?.ToString(),
                    address = (record.RDATA as DnsARecordData)?.Address.ToString(),
                    expired = record.IsExpired(false),
                }).OrderBy(record => record.scope, StringComparer.Ordinal).ToArray();
            var querySpec = scenario.GetProperty("query");
            var client = IPAddress.Parse(querySpec.GetProperty("address").GetString()!);
            byte clientSource = querySpec.GetProperty("source").GetByte();
            var request = Request((ushort)(firstId + index), client, clientSource);
            var reply = cache.Query(request);
            var selected = reply?.Answer.SingleOrDefault(record => record.Type == DnsResourceRecordType.A);
            Console.WriteLine(JsonSerializer.Serialize(new {
                id = scenario.GetProperty("id").GetString(), query_id = request.Identifier,
                query_address = client.ToString(), query_source = clientSource,
                query_ecs = request.GetEDnsClientSubnetOption()?.ToString(),
                entries, selected_address = (selected?.RDATA as DnsARecordData)?.Address.ToString(),
                selected_ttl = selected?.TTL, selected_scope = reply?.GetEDnsClientSubnetOption()?.ScopePrefixLength,
            }));
            index++;
        }
        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");

        DnsDatagram Request(ushort id, IPAddress client, byte source) => new(id, false,
            DnsOpcode.StandardQuery, false, false, true, false, false, false,
            DnsResponseCode.NoError, [question], udpPayloadSize: udpLimit,
            options: EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(source, 0, client));
    }
}
