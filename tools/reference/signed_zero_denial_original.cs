using System.Text.Json;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverSignedEcsScopes
{
    public static async Task ObserveAsync(DnsServer server, string owner, CancellationToken token)
    {
        while (await Console.In.ReadLineAsync(token) is string command)
        {
            if (command == "stop")
                return;
            if (command != "snapshot")
                throw new InvalidDataException("Unknown signed zero-denial observer command");
            var records = new List<DnsResourceRecord>();
            server.CacheZoneManager.ListAllRecords(owner, records);
            var selected = records.Select(record => {
                var special = record.RDATA as DnsCache.DnsSpecialCacheRecordData;
                return new {
                    type = record.Type.ToString(),
                    scope = record.Tag?.GetType().GetProperty("EDnsClientSubnet")?.GetValue(record.Tag)?.ToString(),
                    address = (record.RDATA as DnsARecordData)?.Address.ToString(),
                    ttl = record.TTL, original_ttl = record.OriginalTtlValue,
                    proof = record.DnssecStatus.ToString(),
                    expired = record.IsExpired(false), stale = record.IsStale,
                    special = special?.Type.ToString(), special_rcode = special?.RCODE.ToString(),
                    soa_ttl = special?.Authority.FirstOrDefault(rr => rr.Type == DnsResourceRecordType.SOA)?.TTL,
                    soa_minimum = (special?.Authority.FirstOrDefault(rr => rr.Type == DnsResourceRecordType.SOA)?.RDATA as DnsSOARecordData)?.Minimum,
                };
            }).OrderBy(record => JsonSerializer.Serialize(record), StringComparer.Ordinal);
            Console.WriteLine(JsonSerializer.Serialize(selected));
        }
    }
}
