using System.Net;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("en-US");
using var manifest = JsonDocument.Parse(File.ReadAllText(args[0]));
var expectedDigest = manifest.RootElement.GetProperty("assemblies").EnumerateArray()
    .Single(a => a.GetProperty("name").GetString() == "TechnitiumLibrary.Net").GetProperty("sha256").GetString();
var loadedDigest = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(typeof(DnsResourceRecord).Assembly.Location)));
if (expectedDigest != loadedDigest)
    throw new InvalidDataException("private-record assembly digest differs");

if (args.Length == 2 && args[1] == "--zones")
{
    foreach (var version in new byte[] { 2, 3 })
    {
        using var wire = new MemoryStream();
        using var writer = new BinaryWriter(wire);
        writer.Write(new byte[] { (byte)'D', (byte)'Z', version });
        if (version == 3)
            writer.Write(true);
        writer.Write(2);
        new DnsResourceRecord("fixture.example", DnsResourceRecordType.SOA, DnsClass.IN, 900,
            new DnsSOARecordData("ns.fixture.example", "hostmaster.fixture.example", 127, 3600, 600, 86400, 300))
            .WriteTo(wire);
        if (version == 3)
        {
            writer.Write((byte)1); // AuthRecordInfo v1, disabled flag only.
            writer.Write(false);
        }
        new DnsResourceRecord("www.fixture.example", DnsResourceRecordType.A, DnsClass.IN, 660,
            new DnsARecordData(IPAddress.Parse("192.0.2.19"))).WriteTo(wire);
        if (version == 3)
        {
            writer.Write((byte)1);
            writer.Write(true);
        }

        // Reobserve the fixture through the pinned record decoder. This deliberately
        // does not instantiate a server or apply zone state.
        wire.Position = version == 2 ? 7 : 8;
        var soa = new DnsResourceRecord(wire);
        if (version == 3)
            wire.Position += 2;
        var address = new DnsResourceRecord(wire);
        Console.WriteLine(JsonSerializer.Serialize(new {
            id = $"S02-DZ-{version:00}", version, zone = Convert.ToHexStringLower(wire.ToArray()),
            owner = soa.Name, serial = ((DnsSOARecordData)soa.RDATA).Serial,
            address = ((DnsARecordData)address.RDATA).Address.ToString(), address_ttl = address.TTL
        }));
    }
    return;
}

void Capture(string id, DnsResourceRecordType code, DnsResourceRecordData data)
{
    using var wire = new MemoryStream();
    new DnsResourceRecord("fixture.example", code, DnsClass.IN, 300, data).WriteTo(wire);
    Console.WriteLine(JsonSerializer.Serialize(new { id, code = (ushort)code, rr = Convert.ToHexStringLower(wire.ToArray()) }));
}

Capture("S02-RR-ANAME-001", DnsResourceRecordType.ANAME, new DnsANAMERecordData("Target.Example"));
Capture("S02-RR-FWD-001", DnsResourceRecordType.FWD,
    new DnsForwarderRecordData(DnsTransportProtocol.Tcp, "192.0.2.3", true,
        DnsForwarderRecordProxyType.NoProxy, null, 0, null, null, 17));
Capture("S02-RR-FWD-002", DnsResourceRecordType.FWD,
    new DnsForwarderRecordData(DnsTransportProtocol.Udp, "192.0.2.4", false,
        DnsForwarderRecordProxyType.Socks5, "192.0.2.5", 1080, null, null, 0));
Capture("S02-RR-APP-001", DnsResourceRecordType.APP, new DnsApplicationRecordData("fixture", "Example.Plugin", "{\"x\":\"é\"}"));
Capture("S02-RR-APP-002", DnsResourceRecordType.APP, new DnsApplicationRecordData("fixture", "Example.Plugin", new string('é', 70)));
Capture("S02-RR-OPAQUE-001", (DnsResourceRecordType)65003, new DnsUnknownRecordData([0xc0, 0x0c, 0, 0xff]));
