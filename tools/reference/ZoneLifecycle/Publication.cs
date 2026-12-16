using System.Net;
using System.Net.Sockets;
using System.Reflection;
using DnsServerCore;
using DnsServerCore.Dns;
using DnsServerCore.Dns.ZoneManagers;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using RecordType = TechnitiumLibrary.Net.Dns.ResourceRecords.DnsResourceRecordType;

static partial class ZoneProbe
{
    static async Task Publication(string root)
    {
        const string first = "S06-PUBLISH-001";
        const string second = "S06-PUBLISH-002";
        const string lab = "lab.example.com";
        const string other = "other.example.com";
        const string catalog = "catalog.example.com";

        // WebServiceZonesApi.cs:1967 calls this internal method to import a complete
        // zone. Use the same overwrite flags for both serials, with no administrative API.
        var import = typeof(AuthZoneManager).GetMethod("ImportRecords", BindingFlags.Instance | BindingFlags.NonPublic)!
            .CreateDelegate<Action<AuthZoneManager, string, IReadOnlyList<DnsResourceRecord>, bool, bool, bool>>();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        int port = 54070;
        ushort id = 42000;
        await Session(first, ("initial", m =>
        {
            Primary(m, lab, "host", 2, 100);
            return "created";
        }));
        await Session(first, ("restart-initial", null), ("reject-apex-cname", m =>
        {
            try
            {
                m.SetRecord(lab, new DnsResourceRecord(lab, RecordType.CNAME, DnsClass.IN, 60,
                    new DnsCNAMERecordData("host." + lab)));
            }
            catch (InvalidOperationException ex) when (ex.Message == "Cannot set CNAME record at zone apex.")
            {
                return nameof(InvalidOperationException);
            }
            throw new InvalidDataException("Apex CNAME accepted");
        }), ("duplicate-zone-file", m =>
        {
            using var file = new MemoryStream();
            m.WriteZoneTo(lab, file);
            file.Position = 0;
            try { m.LoadZoneFrom(file, DateTime.UtcNow); }
            catch (DnsServerException ex) when (ex.Message == "Zone already exists: " + lab)
            {
                return nameof(DnsServerException);
            }
            throw new InvalidDataException("Duplicate zone file accepted");
        }));
        await Session(first, ("restart-rejected", null), ("replacement", m =>
        {
            Replace(m, lab, "changed", 12, 101);
            return "imported";
        }));
        await Session(first, ("restart-replacement", null));

        await Session(second, ("initial", m =>
        {
            Primary(m, lab, "host", 2, 100);
            Primary(m, other, "a", 3, 200);
            var zone = m.CreateCatalogZone(catalog) ?? throw new InvalidDataException("Duplicate catalogue");
            zone.Notify = AuthZoneNotify.None;
            m.AddCatalogMemberZone(catalog, m.GetAuthZoneInfo(other));
            m.SaveZoneFile(other);
            return "created";
        }));
        await Session(second, ("restart-initial", null), ("duplicate-origin", m =>
        {
            if (m.CreateCatalogZone(lab) is not null)
                throw new InvalidDataException("Catalogue replaced a primary");
            return "null";
        }), ("self-catalog", m => RejectNonCatalog(m, lab)),
            ("non-catalog", m => RejectNonCatalog(m, other)),
            ("enroll", m =>
        {
            m.AddCatalogMemberZone(catalog, m.GetAuthZoneInfo(lab));
            m.SaveZoneFile(lab);
            return "added";
        }), ("duplicate-membership", m =>
        {
            try { m.AddCatalogMemberZone(catalog, m.GetAuthZoneInfo(lab)); }
            catch (DnsServerException ex) when (ex.Message.Contains("already a member of Catalog zone", StringComparison.Ordinal))
            {
                return nameof(DnsServerException);
            }
            throw new InvalidDataException("Duplicate membership accepted");
        }));
        await Session(second, ("restart-enrolled", null), ("refresh", m =>
        {
            Replace(m, other, "b", 4, 201);
            return "imported";
        }));
        await Session(second, ("restart-refreshed", null), ("remove", m =>
        {
            m.RemoveCatalogMemberZone(m.GetAuthZoneInfo(lab));
            m.SaveZoneFile(lab);
            return "removed";
        }));
        await Session(second, ("restart-removed", null));

        static string RejectNonCatalog(AuthZoneManager manager, string name)
        {
            if (manager.GetAuthZoneInfo(name)?.Type != AuthZoneType.Primary)
                throw new InvalidDataException("Expected a primary as the attempted catalogue");
            try { manager.AddCatalogMemberZone(name, manager.GetAuthZoneInfo(lab)); }
            catch (DnsServerException ex) when (ex.Message == "No such Catalog zone was found: " + name)
            {
                return nameof(DnsServerException);
            }
            throw new InvalidDataException("Accepted a primary as a catalogue");
        }

        void Primary(AuthZoneManager manager, string name, string label, int octet, uint serial)
        {
            var zone = manager.CreatePrimaryZone(name, false) ?? throw new InvalidDataException("Duplicate primary");
            zone.Notify = AuthZoneNotify.None;
            Replace(manager, name, label, octet, serial);
        }

        void Replace(AuthZoneManager manager, string name, string label, int octet, uint serial)
        {
            string target = label + "." + name;
            string ns = "ns." + name;
            import(manager, name, [
                new(name, RecordType.SOA, DnsClass.IN, 300, new DnsSOARecordData(ns, "hostmaster." + name,
                    serial, 14400, 3600, 604800, 300)),
                new(name, RecordType.NS, DnsClass.IN, 300, new DnsNSRecordData(ns)),
                new(target, RecordType.A, DnsClass.IN, 60, new DnsARecordData(IPAddress.Parse($"192.0.2.{octet}"))),
                new("alias." + name, RecordType.CNAME, DnsClass.IN, 60, new DnsCNAMERecordData(target))
            ], true, true, true);
        }

        // DnsServer.DisposeAsync flushes queued zone saves. Each following session
        // constructs a new server and loads that case's files before opening the socket.
        async Task Session(string caseId, params (string Step, Func<AuthZoneManager, string>? Change)[] steps)
        {
            string dir = Directory.CreateDirectory(Path.Combine(root, caseId)).FullName;
            var endpoint = new IPEndPoint(IPAddress.Loopback, ++port);
            await using var log = new LogManager(true, dir);
            await using var server = new DnsServer(dir, dir, endpoint, log, "ns." + lab);
            server.Recursion = DnsServerRecursion.Deny;
            server.DnssecValidation = false;
            var manager = server.AuthZoneManager;
            manager.LoadAllZoneFiles();
            await server.StartAsync(true);
            using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            client.Connect(endpoint);

            foreach (var (step, change) in steps)
            {
                string result = change?.Invoke(manager) ?? "loaded";
                var zones = new List<object> { await Observe(lab) };
                string[] members = [];
                if (caseId == second)
                {
                    zones.Add(await Observe(other));
                    if (manager.GetAuthZoneInfo(catalog)?.Type != AuthZoneType.Catalog)
                        throw new InvalidDataException("Missing catalogue");
                    var records = new List<DnsResourceRecord>();
                    manager.ListAllZoneRecords(catalog, [RecordType.PTR], records);
                    // The catalogue regenerates random owner labels. Retain the sorted member PTR targets.
                    members = records.Select(r => ((DnsPTRRecordData)r.RDATA).Domain + ".").Order(StringComparer.Ordinal).ToArray();
                }
                Emit(new { case_id = caseId, step, result, zones, members });
            }

            async Task<object> Observe(string name)
            {
                // No simultaneous writes. Compare the entire primary record set with
                // live alias and SOA replies at each quiescent observation point.
                var zone = manager.GetAuthZoneInfo(name);
                if (zone?.Type != AuthZoneType.Primary || zone.Disabled)
                    throw new InvalidDataException("No active primary for " + name);
                var records = new List<DnsResourceRecord>();
                manager.ListAllZoneRecords(name, records);
                var soa = records.Single(r => r.Type == RecordType.SOA);
                var alias = records.Single(r => r.Type == RecordType.CNAME);
                var address = records.Single(r => r.Type == RecordType.A);
                if (records.Count != 4 || records.Single(r => r.Type == RecordType.NS).Name != name ||
                    soa.Name != name || alias.Name != "alias." + name || ((DnsCNAMERecordData)alias.RDATA).Domain != address.Name ||
                    alias.TTL != address.TTL || records.Any(r => r.Class != DnsClass.IN))
                    throw new InvalidDataException("Unexpected zone contents for " + name);

                await CheckAnswer(alias.Name, RecordType.A, alias, address);
                await CheckAnswer(name, RecordType.SOA, soa);
                return new {
                    name = zone.Name + ".", serial = ((DnsSOARecordData)soa.RDATA).Serial,
                    alias = alias.Name + ".", target = address.Name + ".",
                    address = ((DnsARecordData)address.RDATA).Address.ToString(), ttl = address.TTL,
                    catalog = zone.CatalogZoneName is string owner ? owner + "." : null
                };
            }

            async Task CheckAnswer(string name, RecordType type, params DnsResourceRecord[] expected)
            {
                var question = new DnsQuestionRecord(name, type, DnsClass.IN);
                var request = new DnsDatagram(++id, false, DnsOpcode.StandardQuery, false, false, false,
                    false, false, false, DnsResponseCode.NoError, [question]);
                using var stream = new MemoryStream();
                request.WriteTo(stream);
                await client.SendAsync(stream.ToArray(), timeout.Token);
                var packet = await client.ReceiveAsync(timeout.Token);
                using var wire = new MemoryStream(packet.Buffer);
                var reply = DnsDatagram.ReadFrom(wire);
                if (!packet.RemoteEndPoint.Equals(endpoint) || reply.ParsingException is not null || wire.Position != wire.Length ||
                    reply.Identifier != id || !reply.IsResponse || !reply.AuthoritativeAnswer || reply.Truncation ||
                    reply.RCODE != DnsResponseCode.NoError || !reply.Question.Single().Equals(question) ||
                    !reply.Answer.SequenceEqual(expected) || !reply.Answer.Select(r => r.TTL).SequenceEqual(expected.Select(r => r.TTL)))
                    throw new InvalidDataException($"Primary and UDP answer differ for {name} {type}");
            }
        }
    }
}
