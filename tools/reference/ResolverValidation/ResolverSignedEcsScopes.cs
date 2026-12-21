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
                throw new InvalidDataException("Unknown signed-scope observer command");

            var records = new List<DnsResourceRecord>();
            server.CacheZoneManager.ListAllRecords(owner, records);
            var selected = records
                .Where(record => record.Type == DnsResourceRecordType.A && record.RDATA is DnsARecordData)
                .Select(record => new {
                    scope = record.Tag?.GetType().GetProperty("EDnsClientSubnet")?.GetValue(record.Tag)?.ToString(),
                    address = ((DnsARecordData)record.RDATA).Address.ToString(),
                    ttl = record.TTL,
                    proof = record.DnssecStatus.ToString(),
                    expired = record.IsExpired(false),
                })
                .OrderBy(record => record.address, StringComparer.Ordinal);
            Console.WriteLine(JsonSerializer.Serialize(selected));
        }
    }
}
