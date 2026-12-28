using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from unsigned DNS-only probe")
    : null;
if (AppDomain.CurrentDomain.GetAssemblies().Any(a => a.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Advisory dependency loaded");
await RunAsync(args);
if (AppDomain.CurrentDomain.GetAssemblies().Any(a => a.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Advisory dependency loaded");

static async Task RunAsync(string[] args)
{
    if (new FileInfo("/proc/self/ns/net").LinkTarget == args[1])
        throw new InvalidOperationException("Run the original only in a new network namespace");
    var dir = args[0];
    using var manifest = JsonDocument.Parse(File.ReadAllText(args[2]));
    var hashes = manifest.RootElement.GetProperty("build_sha256");
    foreach (var assembly in new[] { typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly })
    {
        var name = assembly.GetName().Name!;
        var digest = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
        if (hashes.GetProperty(name).GetString() != digest)
            throw new InvalidDataException($"Reference assembly has the wrong digest: {name}");
        Console.WriteLine(JsonSerializer.Serialize(new { assembly = assembly.FullName, digest }));
    }
    Console.WriteLine(JsonSerializer.Serialize(new { runtime = Environment.Version.ToString(), process = Environment.ProcessId }));
    var endpoint = new IPEndPoint(IPAddress.Loopback, 54054);
    Directory.CreateDirectory(Path.Combine(dir, "zones"));
    await using var log = new LogManager(true, dir);
    await using var server = new DnsServer(dir, dir, endpoint, log, "fixture.example");
    server.DnssecValidation = false;
    server.Recursion = DnsServerRecursion.Deny;
    server.UdpPayloadSize = 1232;
    server.AuthZoneManager.CreatePrimaryZone("fixture.example");
    await server.StartAsync(true);
    using var udp = new UdpClient();
    udp.Connect(endpoint);
    using var tcp = new TcpClient();
    // Bound the complete socket corpus while leaving room for slow isolated hosts.
    using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
    await tcp.ConnectAsync(endpoint, timeout.Token);
    var transfer = tcp.GetStream();

    ushort id = 0;
    foreach (var (advertised, limit) in new (ushort?, int)[] {
        (null, 512), (400, 512), (512, 512), (1024, 1024), (1232, 1232), (4096, 1232)
    })
    foreach (var delta in new[] { -1, 0, 1 })
    {
        id++;
        var questions = new[] { new DnsQuestionRecord("fixture.example", DnsResourceRecordType.TXT, DnsClass.IN) };
        DnsDatagram Query() => new(id, false, DnsOpcode.StandardQuery, false, false,
            true, false, false, false, DnsResponseCode.NoError, questions,
            udpPayloadSize: advertised.HasValue ? (ushort)Math.Max((int)advertised.Value, 512) : (ushort)0);
        DnsDatagram Full(DnsResourceRecord rec) => new(id, true, DnsOpcode.StandardQuery, true, false,
            true, false, false, false, DnsResponseCode.NoError, questions, [rec],
            udpPayloadSize: advertised.HasValue ? (ushort)1232 : (ushort)0);

        DnsResourceRecord Txt(IReadOnlyList<string> strings) => new(
            "fixture.example", DnsResourceRecordType.TXT, DnsClass.IN, 60, new DnsTXTRecordData(strings));
        var wanted = limit + delta;
        var overhead = Wire(Full(Txt([""]))).Length - 1;
        var text = new List<string>();
        for (int remain = wanted - overhead; remain > 0;)
        {
            int length = Math.Min(200, remain - 1);
            text.Add(new string('x', length));
            remain -= length + 1;
        }
        var record = Txt(text);
        if (Wire(Full(record)).Length != wanted)
            throw new InvalidOperationException("fixture did not have requested wire length");
        server.AuthZoneManager.SetRecord("fixture.example", record);
        var request = Wire(Query());
        if (advertised.HasValue)
            BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(request.Length - 8), advertised.Value);
        var (datagram, stream, udpDns, tcpDns) = await ExchangeAsync(udp, transfer, request, timeout.Token);
        if (udpDns.Identifier != id || tcpDns.Identifier != id || tcpDns.Truncation || tcpDns.Answer.Count != 1)
            throw new InvalidDataException($"Incomplete or uncorrelated wire response for {id}");
        Console.WriteLine(JsonSerializer.Serialize(new {
            id, advertised, limit, wanted, udp_size = datagram.Length, udp_tc = udpDns.Truncation,
            udp_id = udpDns.Identifier, udp_answer = udpDns.Answer.Count, udp_rcode = udpDns.RCODE.ToString(),
            udp_opt = udpDns.EDNS?.UdpPayloadSize, tcp_size = stream.Length, tcp_id = tcpDns.Identifier,
            udp_hex = Convert.ToHexStringLower(datagram), tcp_hex = Convert.ToHexStringLower(stream)
        }));
    }
    server.AuthZoneManager.SetRecords("fixture.example", Enumerable.Range(0, 40).Select(n =>
        new DnsResourceRecord("host0.fixture.example", DnsResourceRecordType.A, DnsClass.IN, 60,
            new DnsARecordData(IPAddress.Parse($"192.0.2.{n}")))).ToArray());
    ushort serviceId = 0;
    foreach (var type in new[] {
        DnsResourceRecordType.MX, DnsResourceRecordType.SRV,
        DnsResourceRecordType.SVCB, DnsResourceRecordType.HTTPS
    })
    foreach (var oversized in new[] { false, true })
    {
        serviceId++;
        var answers = Enumerable.Range(0, oversized ? 40 : 1).Select(n =>
            new DnsResourceRecord("fixture.example", type, DnsClass.IN, 60, ServiceData(type, n))).ToArray();
        server.AuthZoneManager.SetRecords("fixture.example", answers);
        var query = new DnsDatagram(serviceId, false, DnsOpcode.StandardQuery, false, false,
            true, false, false, false, DnsResponseCode.NoError,
            [new DnsQuestionRecord("fixture.example", type, DnsClass.IN)], udpPayloadSize: 512);
        var (datagram, stream, udpDns, tcpDns) = await ExchangeAsync(udp, transfer, Wire(query), timeout.Token);
        if (udpDns.Identifier != serviceId || tcpDns.Identifier != serviceId ||
            udpDns.RCODE != DnsResponseCode.NoError || tcpDns.RCODE != DnsResponseCode.NoError)
            throw new InvalidDataException($"Uncorrelated service response for {type}/{oversized}");
        Console.WriteLine(JsonSerializer.Serialize(new {
            service_id = serviceId, rr_type = type.ToString(), oversized,
            udp_size = datagram.Length, udp_tc = udpDns.Truncation,
            udp_opt = udpDns.EDNS?.UdpPayloadSize, udp_authority = udpDns.Authority.Count,
            udp_service = udpDns.Answer.Select(ServiceKey).Order(StringComparer.Ordinal),
            udp_glue = Glue(udpDns), tcp_size = stream.Length, tcp_tc = tcpDns.Truncation,
            tcp_opt = tcpDns.EDNS?.UdpPayloadSize, tcp_authority = tcpDns.Authority.Count,
            tcp_service = tcpDns.Answer.Select(ServiceKey).Order(StringComparer.Ordinal),
            tcp_glue = Glue(tcpDns)
        }));
    }

    ObserveSoaLayouts();
    await ReplayBoundaries(server, udp, transfer, args[3], args[4], args[5], args[6], timeout.Token);
    await server.StopAsync();
}

static async Task<(byte[] Udp, byte[] Tcp, DnsDatagram UdpDns, DnsDatagram TcpDns)> ExchangeAsync(
    UdpClient udp, NetworkStream tcp, byte[] query, CancellationToken token)
{
    await udp.SendAsync(query, token);
    var datagram = (await udp.ReceiveAsync(token)).Buffer;
    var prefix = new byte[2];
    BinaryPrimitives.WriteUInt16BigEndian(prefix, (ushort)query.Length);
    await tcp.WriteAsync(prefix, token);
    await tcp.WriteAsync(query, token);
    await tcp.ReadExactlyAsync(prefix, token);
    var stream = new byte[BinaryPrimitives.ReadUInt16BigEndian(prefix)];
    await tcp.ReadExactlyAsync(stream, token);
    using var udpBytes = new MemoryStream(datagram);
    using var tcpBytes = new MemoryStream(stream);
    var udpDns = DnsDatagram.ReadFrom(udpBytes);
    var tcpDns = DnsDatagram.ReadFrom(tcpBytes);
    if (udpBytes.Position != udpBytes.Length || tcpBytes.Position != tcpBytes.Length)
        throw new InvalidDataException("A response had unparsed bytes");
    return (datagram, stream, udpDns, tcpDns);
}

static DnsResourceRecordData ServiceData(DnsResourceRecordType type, int n)
{
    string target = $"host{n}.fixture.example";
    return type switch
    {
        DnsResourceRecordType.MX => new DnsMXRecordData(1, target),
        DnsResourceRecordType.SRV => new DnsSRVRecordData(1, 0, 443, target),
        DnsResourceRecordType.SVCB or DnsResourceRecordType.HTTPS =>
            new DnsSVCBRecordData(1, target, new Dictionary<DnsSvcParamKey, DnsSvcParamValue>()),
        _ => throw new ArgumentOutOfRangeException(nameof(type)),
    };
}

static string ServiceKey(DnsResourceRecord record)
{
    string data = record.RDATA switch
    {
        DnsMXRecordData mx => $"{mx.Preference} {mx.Exchange}",
        DnsSRVRecordData srv => $"{srv.Priority} {srv.Weight} {srv.Port} {srv.Target}",
        DnsSVCBRecordData svcb when svcb.SvcParams.Count == 0 => $"{svcb.SvcPriority} {svcb.TargetName}",
        _ => throw new InvalidDataException("Unexpected service record data"),
    };
    return $"{record.Name} {record.TTL} {record.Class} {record.Type} {data}";
}

static IEnumerable<string> Glue(DnsDatagram response) => response.Additional
    .Where(rec => rec.Type != DnsResourceRecordType.OPT)
    .Select(rec => $"{rec.Name} {rec.TTL} {rec.Class} {((DnsARecordData)rec.RDATA).Address}")
    .Order(StringComparer.Ordinal);

static void ObserveSoaLayouts()
{
    ushort id = 300;
    foreach (var (prefix, compressed) in new[] { ("probe", false), ("probe", true), ("longer-probe", true) })
    {
        id++;
        var question = new DnsQuestionRecord($"{prefix}.example", DnsResourceRecordType.SOA, DnsClass.IN);
        var soa = new DnsResourceRecord("example", DnsResourceRecordType.SOA, DnsClass.IN, 300,
            new DnsSOARecordData("ns.example", "hostmaster.example", 127, 3600, 600, 86400, 900));
        var marker = new DnsResourceRecord("marker.example", DnsResourceRecordType.A, DnsClass.IN, 300,
            new DnsARecordData(IPAddress.Parse("192.0.2.19")));

        using var wire = new MemoryStream();
        wire.Write([(byte)(id >> 8), (byte)(id & 255), 0x84, 0, 0, 1, 0, 2, 0, 0, 0, 0]);
        List<DnsDomainOffset>? offsets = compressed ? [] : null;
        question.WriteTo(wire, offsets);
        long ownerOffset = wire.Position;
        soa.WriteTo(wire, offsets);
        long markerOffset = wire.Position;
        marker.WriteTo(wire, offsets);

        wire.Position = ownerOffset;
        _ = DnsDatagram.DeserializeDomainName(wire);
        int lengthOffset = checked((int)wire.Position) + 8;
        var raw = wire.ToArray();
        ushort rdlength = BinaryPrimitives.ReadUInt16BigEndian(raw.AsSpan(lengthOffset));
        if (lengthOffset + 2 + rdlength != markerOffset)
            throw new InvalidDataException("SOA RDLENGTH did not end at the next record");
        wire.Position = 0;
        var read = DnsDatagram.ReadFrom(wire);
        if (read.Identifier != id || read.Answer.Count != 2 || wire.Position != wire.Length)
            throw new InvalidDataException("Incomplete reference SOA layout");
        var data = (DnsSOARecordData)read.Answer[0].RDATA;
        var following = (DnsARecordData)read.Answer[1].RDATA;

        var shifted = (byte[])raw.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(shifted.AsSpan(lengthOffset), (ushort)(rdlength - 1));
        var shiftedLength = BinaryPrimitives.ReadUInt16BigEndian(shifted.AsSpan(lengthOffset));
        if (lengthOffset + 2 + shiftedLength == markerOffset)
            throw new InvalidDataException("Shifted SOA length still matched the next record");

        using var malformed = new MemoryStream(shifted);
        bool originalAcceptedShift;
        try
        {
            _ = DnsDatagram.ReadFrom(malformed);
            originalAcceptedShift = true;
        }
        catch (Exception error) when (error is IOException or FormatException or ArgumentException)
        {
            originalAcceptedShift = false;
        }
        Console.WriteLine(JsonSerializer.Serialize(new {
            soa_id = id, input_rdlength = rdlength,
            question = read.Question[0].Name, mname = data.PrimaryNameServer, rname = data.ResponsiblePerson.Replace('@', '.'),
            serial = data.Serial, refresh = data.Refresh, retry = data.Retry, expire = data.Expire,
            minimum = data.Minimum, next_owner = read.Answer[1].Name, next_ipv4 = following.Address.ToString(),
            shifted_boundary_rejected = true, original_reader_accepted_shift = originalAcceptedShift
        }));
    }
}

static byte[] Wire(DnsDatagram datagram)
{
    using var bytes = new MemoryStream();
    datagram.WriteTo(bytes);
    return bytes.ToArray();
}

// S03-UDP-002. Install only the synthetic response provider. The original
// server still parses queries, chooses its send budget and writes both sockets.
static async Task ReplayBoundaries(DnsServer server, UdpClient udp, NetworkStream tcp,
    string corpus, string identities, string dnssecCorpus, string repositoryRoot, CancellationToken token)
{
    using var core = JsonDocument.Parse(File.ReadAllText(identities));
    var assembly = typeof(IDnsPostProcessor).Assembly;
    var identity = core.RootElement.GetProperty("provenance").GetProperty("assemblies")
        .EnumerateArray().Single(row => row.GetProperty("identity").GetString() == assembly.FullName);
    var digest = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
    if (identity.GetProperty("sha256").GetString() != digest)
        throw new InvalidDataException("Unexpected application interface assembly");
    Console.WriteLine(JsonSerializer.Serialize(new { assembly = assembly.FullName, digest }));

    var manager = server.DnsApplicationManager;
    var field = manager.GetType().GetField("_dnsPostProcessors",
        System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)
        ?? throw new InvalidOperationException("Missing pinned application hook");
    if (manager.DnsPostProcessors.Count != 0)
        throw new InvalidOperationException("Unexpected installed post-processor");
    var provider = new BoundaryResponse();
    field.SetValue(manager, new IDnsPostProcessor[] { provider });
    foreach (var row in File.ReadLines(corpus))
    {
        var fields = row.Split('\t');
        var seed = Convert.FromBase64String(fields[1]);
        var offered = BinaryPrimitives.ReadUInt16BigEndian(seed.AsSpan(1));
        var cap = BinaryPrimitives.ReadUInt16BigEndian(seed.AsSpan(3));
        // With EDNS absent both implementations always use 512.
        server.UdpPayloadSize = seed[0] == 0 ? (ushort)1232 : cap;
        var full = provider.Select(seed[5..]);
        var query = new DnsDatagram(full.Identifier, false, DnsOpcode.StandardQuery, false, false,
            false, false, false, false, DnsResponseCode.NoError, full.Question,
            udpPayloadSize: seed[0] == 0 ? (ushort)0 : (ushort)Math.Max(512, (int)offered));
        var request = Wire(query);
        if (seed[0] != 0)
            BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(request.Length - 8), offered);
        var (datagram, stream, udpDns, tcpDns) = await ExchangeAsync(udp, tcp, request, token);
        if (udpDns.Identifier != full.Identifier || tcpDns.Identifier != full.Identifier ||
            provider.Calls != 2 || udpDns.ParsingException != null || tcpDns.ParsingException != null)
            throw new InvalidDataException($"Boundary replay failed for {fields[0]}");
        Console.WriteLine(JsonSerializer.Serialize(new {
            boundary = fields[0], udp_hex = Convert.ToHexStringLower(datagram),
            tcp_hex = Convert.ToHexStringLower(stream)
        }));
    }

    await ReplaySignedBoundaries(server, udp, tcp, provider, dnssecCorpus, repositoryRoot, token);
}

static async Task ReplaySignedBoundaries(DnsServer server, UdpClient udp, NetworkStream tcp,
    BoundaryResponse provider, string corpus, string repositoryRoot, CancellationToken token)
{
    var root = Path.GetFullPath(repositoryRoot);
    server.UdpPayloadSize = 4096;
    foreach (var row in File.ReadLines(corpus))
    {
        var fields = row.Split('\t');
        if (fields.Length != 2)
            throw new InvalidDataException("Invalid signed DNSSEC boundary manifest");

        var fixturePath = Path.GetFullPath(Path.Combine(root, fields[1]));
        if (!fixturePath.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            throw new InvalidDataException("Signed DNSSEC fixture escaped the project root");
        var source = await File.ReadAllBytesAsync(fixturePath, token);
        foreach (var budget in new[] { (ushort)1232, (ushort)4095, (ushort)4096 })
        {
            var selected = provider.Select(source);
            if (!HasRrsig(selected))
                throw new InvalidDataException($"Signed DNSSEC fixture has no RRSIG: {fields[0]}");

            var query = new DnsDatagram(selected.Identifier, false, DnsOpcode.StandardQuery,
                false, false, true, false, false, false, DnsResponseCode.NoError,
                selected.Question, udpPayloadSize: budget, ednsFlags: EDnsHeaderFlags.DNSSEC_OK);
            var request = Wire(query);
            var (datagram, stream, udpDns, tcpDns) = await ExchangeAsync(udp, tcp, request, token);
            var fits = source.Length <= budget;
            if (datagram.Length > budget || udpDns.Truncation == fits || tcpDns.Truncation ||
                udpDns.Identifier != selected.Identifier || tcpDns.Identifier != selected.Identifier ||
                provider.Calls != 2 || !HasRrsig(tcpDns) || stream.Length != source.Length)
                throw new InvalidDataException(
                    $"Signed DNSSEC boundary replay failed for {fields[0]} at {budget}: " +
                    $"source={source.Length}, udp={datagram.Length}, udpTc={udpDns.Truncation}, " +
                    $"fits={fits}, tcp={stream.Length}, tcpTc={tcpDns.Truncation}, " +
                    $"udpId={udpDns.Identifier}, tcpId={tcpDns.Identifier}, calls={provider.Calls}, " +
                    $"tcpHasRrsig={HasRrsig(tcpDns)}");

            Console.WriteLine(JsonSerializer.Serialize(new {
                dnssec_boundary = $"{fields[0]}@{budget}",
                udp_hex = Convert.ToHexStringLower(datagram),
                tcp_hex = Convert.ToHexStringLower(stream)
            }));
        }
    }
}

static bool HasRrsig(DnsDatagram response) => response.Answer
    .Concat(response.Authority)
    .Concat(response.Additional)
    .Any(record => record.Type == DnsResourceRecordType.RRSIG);

sealed class BoundaryResponse : IDnsPostProcessor
{
    private byte[] wire = [];
    private int calls;
    public int Calls => Volatile.Read(ref calls);

    public DnsDatagram Select(byte[] bytes)
    {
        wire = bytes;
        Volatile.Write(ref calls, 0);
        using var buffer = new MemoryStream(bytes);
        var full = DnsDatagram.ReadFrom(buffer);
        if (buffer.Position != buffer.Length || full.ParsingException != null)
            throw new InvalidDataException("Malformed boundary fixture", full.ParsingException);
        return full;
    }

    public Task<DnsDatagram?> PostProcessAsync(DnsDatagram request, IPEndPoint remote,
        DnsTransportProtocol protocol, DnsDatagram response)
    {
        using var buffer = new MemoryStream(wire);
        var selected = DnsDatagram.ReadFrom(buffer);
        if (request.Identifier != selected.Identifier || !request.Question.SequenceEqual(selected.Question))
            return Task.FromResult<DnsDatagram?>(null);
        selected.Tag = response.Tag;
        Interlocked.Increment(ref calls);
        return Task.FromResult<DnsDatagram?>(selected);
    }
}
