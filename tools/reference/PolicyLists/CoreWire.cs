using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class CoreWire
{
    public static async Task RunAsync(string scratch, string inputPath)
    {
        using var inputs = JsonDocument.Parse(File.ReadAllText(inputPath));
        var root = inputs.RootElement;
        bool captureReports = root.TryGetProperty("sources", out var sources);
        var endpoint = new IPEndPoint(IPAddress.Loopback, 54054);
        await using var log = new LogManager(true, scratch);
        await using var server = new DnsServer(scratch, scratch, endpoint, log, root.GetProperty("server_domain").GetString()!);
        server.DnssecValidation = false;
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = true;
        server.BlockingType = DnsServerBlockingType.NxDomain;
        server.BlockingAnswerTtl = 30;
        server.AllowTxtBlockingReport = captureReports;
        server.UdpPayloadSize = 1232;
        var lists = server.BlockListZoneManager;
        var load = lists.GetType().GetMethod("LoadBlockLists", BindingFlags.Instance | BindingFlags.NonPublic)!;
        await server.StartAsync(true);
        lists.BlockListUpdateIntervalHours = 0;
        string[] urls;
        if (captureReports)
        {
            var cachePath = lists.GetType().GetMethod("GetBlockListFilePath", BindingFlags.Instance | BindingFlags.NonPublic)!;
            urls = sources.EnumerateObject().Select(source => {
                var uri = new Uri(source.Name);
                string path = (string)cachePath.Invoke(lists, [uri])!;
                File.WriteAllText(path, source.Value.GetString()!);
                return uri.AbsoluteUri;
            }).ToArray();
        }
        else
        {
            string path = Path.Combine(scratch, "feed.txt");
            File.WriteAllText(path, root.GetProperty("feed").GetString()!);
            urls = [new Uri(path).AbsoluteUri];
        }
        lists.BlockListUrls = urls;
        load.Invoke(lists, []);
        using var udp = new UdpClient();
        udp.Connect(endpoint);
        using var tcp = new TcpClient();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        await tcp.ConnectAsync(endpoint, deadline.Token);
        using var stream = tcp.GetStream();
        foreach (var query in root.GetProperty("queries").EnumerateArray())
        {
            server.AllowTxtBlockingReport = query.TryGetProperty("reporting", out var reporting)
                ? reporting.GetBoolean() : captureReports;
            if (captureReports && query.TryGetProperty("remove_second_source", out var remove)
                && remove.GetBoolean() && lists.BlockListUrls.Count == 2)
            {
                lists.BlockListUrls = urls[..1];
                load.Invoke(lists, []);
            }
            ushort id = query.GetProperty("id").GetUInt16();
            string name = query.GetProperty("name").GetString()!;
            var type = Enum.Parse<DnsResourceRecordType>(query.GetProperty("type").GetString()!);
            ushort udpSize = query.GetProperty("edns").GetBoolean() ? (ushort)1232 : ushort.MinValue;
            var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false, true,
                false, false, query.GetProperty("cd").GetBoolean(), DnsResponseCode.NoError,
                [new DnsQuestionRecord(name, type, DnsClass.IN)], udpPayloadSize: udpSize);
            using var payload = new MemoryStream();
            request.WriteTo(payload);
            var bytes = payload.ToArray();
            var length = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(length, checked((ushort)bytes.Length));
            await stream.WriteAsync(length, deadline.Token);
            await stream.WriteAsync(bytes, deadline.Token);
            await stream.ReadExactlyAsync(length, deadline.Token);
            var tcpAnswer = new byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
            await stream.ReadExactlyAsync(tcpAnswer, deadline.Token);
            await udp.SendAsync(bytes, deadline.Token);
            var udpAnswer = await udp.ReceiveAsync(deadline.Token);
            if (!udpAnswer.RemoteEndPoint.Equals(endpoint))
                throw new InvalidDataException($"unexpected source address {udpAnswer.RemoteEndPoint}");
            var packet = new {
                id, query_hex = Convert.ToHexStringLower(bytes),
                udp_hex = Convert.ToHexStringLower(udpAnswer.Buffer), tcp_hex = Convert.ToHexStringLower(tcpAnswer)
            };
            if (captureReports)
                Console.WriteLine(JsonSerializer.Serialize(new { packet, report = ReadReport(udpAnswer.Buffer) }));
            else
                Console.WriteLine(JsonSerializer.Serialize(packet));
        }
        await server.StopAsync();
    }

    private static object ReadReport(byte[] data)
    {
        using var stream = new MemoryStream(data);
        var response = DnsDatagram.ReadFrom(stream);
        if (stream.Position != stream.Length)
            throw new InvalidDataException("unparsed bytes in the original response");
        return new {
            rcode = (int)response.RCODE,
            ttl = response.Answer.Count > 0 ? response.Answer[0].TTL : response.Authority[0].TTL,
            txt = response.Answer.Select(record => ((DnsTXTRecordData)record.RDATA).GetText()).ToArray(),
            ede = response.EDNS?.Options.Select(option => {
                var error = (EDnsExtendedDnsErrorOptionData)option.Data;
                return new { code = (int)error.InfoCode, text = error.ExtraText };
            }).ToArray() ?? []
        };
    }
}
