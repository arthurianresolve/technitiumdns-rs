using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

static class DecodeProbe
{
    static void Main(string[] args)
    {
        if (args.Length != 4 || !OperatingSystem.IsLinux() || !args[1].StartsWith("net:[", StringComparison.Ordinal)
            || new FileInfo("/proc/self/ns/net").LinkTarget is not string current || current == args[1]
            || !File.ReadLines("/proc/net/dev").Skip(2).Select(line => line.Split(':')[0].Trim()).SequenceEqual(["lo"])
            || Directory.EnumerateFileSystemEntries(args[0]).Any())
            throw new ArgumentException("Use an empty config directory and a fresh loopback-only network namespace");

        CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
        AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
            ? throw new FileNotFoundException("Excluded advisory dependency from decode capture") : null;
        CheckAssemblies();
        using var manifest = JsonDocument.Parse(File.ReadAllText(args[2]));
        using var provenance = JsonDocument.Parse(File.ReadAllText(args[3]));
        var hashes = manifest.RootElement.GetProperty("build_sha256");
        var common = provenance.RootElement.GetProperty("provenance").GetProperty("assemblies").EnumerateArray()
            .Single(row => row.GetProperty("identity").GetString()!.StartsWith("DnsServerCore.ApplicationCommon, ", StringComparison.Ordinal));
        foreach (var assembly in new[] { typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly, typeof(IDnsRequestBlockingHandler).Assembly })
        {
            string name = assembly.GetName().Name!;
            string digest = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
            string? expected = name == "DnsServerCore.ApplicationCommon"
                ? common.GetProperty("sha256").GetString() : hashes.GetProperty(name).GetString();
            if (digest != expected)
                throw new InvalidDataException($"Reference assembly has the wrong digest: {name}");
            Emit(new { assembly = assembly.FullName, digest });
        }
        Emit(new { runtime = Environment.Version.ToString(), process = Environment.ProcessId });

        ushort id = 43000;
        foreach (bool boundary in new[] { false, true })
        foreach (bool empty in new[] { false, true })
        foreach (bool compressed in new[] { false, true })
            Observe(++id, boundary, empty, compressed);
        CheckAssemblies();
    }

    static void Emit(object value) => Console.WriteLine(JsonSerializer.Serialize(value));

    static void CheckAssemblies()
    {
        if (AppDomain.CurrentDomain.GetAssemblies().Any(a => a.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");
    }

    // Fixed RFC 1035 NS response and two additional records. Build the bytes
    // directly so compression layout is independent of either DNS encoder.
    static byte[] Packet(ushort id, bool boundary, bool empty, bool compressed)
    {
        using var wire = new MemoryStream();
        void Word(ushort value)
        {
            Span<byte> bytes = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(bytes, value);
            wire.Write(bytes);
        }
        void Label(string value)
        {
            wire.WriteByte((byte)value.Length);
            wire.Write(Encoding.ASCII.GetBytes(value));
        }
        void QuestionName()
        {
            Label("lab");
            Label("example");
            Label("com");
            wire.WriteByte(0);
        }
        void Owner()
        {
            if (compressed)
                Word(0xc00c);
            else
                QuestionName();
        }
        void Server()
        {
            if (boundary)
            {
                Label(new string('a', 63));
                Label(new string('b', 63));
                Label(new string('c', 63));
                Label(new string('d', 45));
            }
            else
                Label("ns");
            Owner();
        }

        Word(id);
        wire.Write([0x84, 0, 0, 1, 0, 1, 0, 0, 0, 2]);
        QuestionName();
        Word(2);
        Word(1);
        Owner();
        wire.Write([0, 2, 0, 1, 0, 0, 1, 44]);
        Word((ushort)((boundary ? 238 : 3) + (compressed ? 2 : 17)));
        ushort target = (ushort)wire.Position;
        Server();

        void Additional(ushort type, ushort ttl, byte[] payload)
        {
            if (compressed)
                Word((ushort)(0xc000 | target));
            else
                Server();
            Word(type);
            Word(1);
            Word(0);
            Word(ttl);
            Word((ushort)payload.Length);
            wire.Write(payload);
        }
        Additional(65003, 60, empty ? [] : [1, 2, 3]);
        Additional(1, 90, [192, 0, 2, 17]);
        return wire.ToArray();
    }

    static void Observe(ushort id, bool boundary, bool empty, bool compressed)
    {
        byte[] wire = Packet(id, boundary, empty, compressed);
        using var input = new MemoryStream(wire, writable: false);
        var packet = DnsDatagram.ReadFrom(input);
        if (packet.ParsingException is not null || packet.Identifier != id ||
            input.Position != wire.Length || !packet.IsResponse || !packet.AuthoritativeAnswer ||
            packet.Truncation || packet.RCODE != DnsResponseCode.NoError || packet.Answer.Count != 1 ||
            packet.Authority.Count != 0 || packet.Additional.Count != 2)
            throw new InvalidDataException($"Reference did not consume fixture {id}", packet.ParsingException);
        var question = packet.Question.Single();
        if (question.Type != DnsResourceRecordType.NS || question.Class != DnsClass.IN)
            throw new InvalidDataException($"Unexpected question for fixture {id}");
        var records = packet.Answer.Concat(packet.Additional).Select(rr => new {
            offset = rr.DatagramOffset, owner = rr.Name + ".", type = (ushort)rr.Type,
            @class = (ushort)rr.Class, ttl = rr.TTL,
            data = rr.RDATA switch {
                DnsNSRecordData ns => ns.NameServer + ".",
                DnsUnknownRecordData opaque => Convert.ToHexStringLower(opaque.DATA),
                DnsARecordData address => address.Address.ToString(),
                _ => throw new InvalidDataException($"Unexpected record in fixture {id}")
            }
        }).ToArray();
        Emit(new {
            case_id = "S02-DECODE-001", id, boundary, empty, compressed,
            input_hex = Convert.ToHexStringLower(wire), consumed = input.Position,
            question = question.Name + ".", rrs = records
        });
    }
}
