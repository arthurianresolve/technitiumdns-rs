using System.Net;
using System.Net.Sockets;
using DnsServerCore;
using DnsServerCore.Dns;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using RecordType = TechnitiumLibrary.Net.Dns.ResourceRecords.DnsResourceRecordType;

static partial class ZoneProbe
{
    static async Task Delegation(string root)
    {
        const string apex = "lab.example.com";
        const string primary = "ns." + apex;
        const string child = "child." + apex;
        const string glue = "ns." + child;
        const RecordType deleg = (RecordType)61440;
        const RecordType parameter = (RecordType)54;
        const RecordType unrelated = (RecordType)65003;
        (string Name, RecordType Type)[] questions = [
            (child, RecordType.NS), (glue, RecordType.A), (child, RecordType.DS),
            (child, deleg), (child, parameter), (child, unrelated)
        ];

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        for (int phase = 0; phase < 7; phase++)
        {
            string dir = Directory.CreateDirectory(Path.Combine(root, $"phase-{phase}")).FullName;
            await Observe(dir, phase, false);
            // DisposeAsync drains the original server's pending zone saves.
            if (!File.Exists(Path.Combine(dir, "zones", apex + ".zone")))
                throw new InvalidDataException("Expected a zone file after shutdown");
            await Observe(dir, phase, true);
        }

        async Task Observe(string dir, int phase, bool reload)
        {
            var endpoint = new IPEndPoint(IPAddress.Loopback, 54100 + phase * 2 + (reload ? 1 : 0));
            await using var log = new LogManager(true, dir);
            await using var server = new DnsServer(dir, dir, endpoint, log, primary);
            server.Recursion = DnsServerRecursion.Allow;
            server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
            var manager = server.AuthZoneManager;
            manager.LoadAllZoneFiles();
            if (!reload)
            {
                var zone = manager.CreatePrimaryZone(apex, false) ?? throw new InvalidDataException("Duplicate primary");
                zone.Notify = AuthZoneNotify.None;
                void Set(string name, RecordType type, uint ttl, DnsResourceRecordData data)
                    => manager.SetRecord(apex, new DnsResourceRecord(name, type, DnsClass.IN, ttl, data));
                void Opaque(RecordType type, uint ttl, string hex)
                    => Set(child, type, ttl, new DnsUnknownRecordData(Convert.FromHexString(hex)));

                // NS, NS+opaque, NS+DS, NS+DS+opaque, DELEG, DELEGPARAM, all opaque.
                if (phase <= 3)
                {
                    Set(child, RecordType.NS, 60, new DnsNSRecordData(glue));
                    Set(glue, RecordType.A, 60, new DnsARecordData(IPAddress.Parse("192.0.2.5")));
                }
                if (phase is 2 or 3)
                    Set(child, RecordType.DS, 60, new DnsDSRecordData(1234, DnssecAlgorithm.ED25519,
                        DnssecDigestType.SHA256, Enumerable.Repeat((byte)0xab, 32).ToArray()));
                if (phase is 1 or 3 or 4 or 6)
                    Opaque(deleg, 71, "ff780003c00c00");
                if (phase is 1 or 3 or 5 or 6)
                    Opaque(parameter, 72, "00ab00");
                if (phase == 6)
                    Opaque(unrelated, 73, "c00c33");
                Set(apex, RecordType.NS, 300, new DnsNSRecordData(primary));
                Set(apex, RecordType.SOA, 300, new DnsSOARecordData(primary, "hostmaster." + apex,
                    (uint)(100 + phase), 14400, 3600, 604800, 300));
                manager.SaveZoneFile(apex);
            }

            var soa = (DnsSOARecordData)manager.GetRecords(apex, apex, RecordType.SOA).Single().RDATA;
            var records = new List<DnsResourceRecord>();
            manager.ListAllZoneRecords(apex, records);
            var opaque = records.Where(r => r.Type is deleg or parameter or unrelated)
                .OrderBy(r => r.Type)
                .Select(r => new {
                    owner = r.Name + ".", type = (ushort)r.Type, @class = (ushort)r.Class, ttl = r.TTL,
                    rdata = Convert.ToHexStringLower(((DnsUnknownRecordData)r.RDATA).DATA)
                }).ToArray();

            await server.StartAsync(true);
            using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            client.Connect(endpoint);
            var queries = new List<object>();
            foreach (var (name, type) in questions)
            {
                ushort id = (ushort)(42001 + phase * 10 + queries.Count);
                var question = new DnsQuestionRecord(name, type, DnsClass.IN);
                var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false,
                    false, false, false, false, DnsResponseCode.NoError, [question]);
                using var wire = new MemoryStream();
                request.WriteTo(wire);
                var bytes = wire.ToArray();
                await client.SendAsync(bytes, timeout.Token);
                var packet = await client.ReceiveAsync(timeout.Token);
                using var stream = new MemoryStream(packet.Buffer);
                var response = DnsDatagram.ReadFrom(stream);
                if (!packet.RemoteEndPoint.Equals(endpoint) || response.ParsingException is not null ||
                    stream.Position != stream.Length || !response.IsResponse || response.Identifier != id ||
                    response.OPCODE != DnsOpcode.StandardQuery || !response.Question.Single().Equals(question))
                    throw new InvalidDataException($"Invalid or uncorrelated UDP response for {id}");
                queries.Add(new {
                    id, query_hex = Convert.ToHexStringLower(bytes), response_hex = Convert.ToHexStringLower(packet.Buffer)
                });
            }
            await server.StopAsync();
            Emit(new { phase, stage = reload ? "reloaded" : "initial", serial = soa.Serial, opaque, queries });
        }
    }
}
