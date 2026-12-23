using var clientA = await DeadlineClient.OpenAsync(spec.GetProperty("transports")[0].GetString()!, "127.0.0.31", listen, timeout.Token);
using var clientB = await DeadlineClient.OpenAsync(spec.GetProperty("transports")[1].GetString()!, "127.0.0.32", listen, timeout.Token);
using var warmChannel = await DeadlineClient.OpenAsync("udp", "127.0.0.33", listen, timeout.Token);
byte[] Ask(ushort id) => Wire(new DnsDatagram(id, false, DnsOpcode.StandardQuery,
    false, false, true, false, false, false, DnsResponseCode.NoError, [question], udpPayloadSize: limit));
object Received(byte[] wire, ushort id) => new { kind = "response", id, wire_hex = Convert.ToHexStringLower(wire) };
byte[] queryA = Ask(firstId), queryB = Ask(checked((ushort)(firstId + 1)));
queries.Add(Convert.ToHexStringLower(queryA)); queries.Add(Convert.ToHexStringLower(queryB));
long start = Stopwatch.GetTimestamp();
await clientA.SendAsync(queryA, timeout.Token);
peerRequest = await upstream.ReceiveAsync(timeout.Token);
var peerQuery = Read(peerRequest.Buffer);
if (!peerRequest.RemoteEndPoint.Address.Equals(IPAddress.Loopback) || peerQuery.IsResponse ||
    peerQuery.Question.Count != 1 || !peerQuery.Question[0].Equals(question) || peerQuery.DnssecOk)
    throw new InvalidDataException("Deadline peer question differs");
await Task.Delay(spec.GetProperty("second_delay_ms").GetInt32(), timeout.Token);
double secondSent = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
await clientB.SendAsync(queryB, timeout.Token);
await Task.Delay(spec.GetProperty("attachment_observation_ms").GetInt32(), timeout.Token);
Task rootTask = PendingTask();
var bothAttached = WaiterInspector.Read(rootTask);
if (bothAttached.active_when_any != 2) throw new InvalidDataException("Both original callers did not attach");
byte[] early = await clientA.ReceiveAsync(timeout.Token);
double firstReply = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
var afterFirst = WaiterInspector.Read(rootTask);
if (afterFirst.active_when_any != 1 || !ReferenceEquals(rootTask, PendingTask()))
    throw new InvalidDataException("Original survivor or worker lost after caller deadline");
await Task.Delay(spec.GetProperty("release_after_timeout_ms").GetInt32(), timeout.Token);
while (Stopwatch.GetElapsedTime(start).TotalMilliseconds - firstReply < spec.GetProperty("release_after_timeout_ms").GetInt32())
    await Task.Delay(1, timeout.Token);
var beforeRelease = WaiterInspector.Read(rootTask);
bool rootStable = ReferenceEquals(rootTask, PendingTask());
int mapBeforeRelease = PendingWorkers(), queueBeforeRelease = QueueOccupancy();
if (beforeRelease.active_when_any != 1 || !rootStable || mapBeforeRelease != 1 || queueBeforeRelease != 0 || upstream.Client.Available != 0)
    throw new InvalidDataException("Original shared work changed before release");
double released = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
var answerRecord = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, ttl, new DnsARecordData(answerAddress));
var peerResponse = new DnsDatagram(peerQuery.Identifier, true, DnsOpcode.StandardQuery,
    false, false, true, true, false, false, DnsResponseCode.NoError, peerQuery.Question, [answerRecord], udpPayloadSize: limit);
responseWire = Wire(peerResponse);
await upstream.SendAsync(responseWire, peerRequest.RemoteEndPoint, timeout.Token);
byte[] later = await clientB.ReceiveAsync(timeout.Token);
double secondReply = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
replies = [Received(early, firstId), Received(later, checked((ushort)(firstId + 1)))];
warmQuery = Ask(checked((ushort)(firstId + 2)));
await warmChannel.SendAsync(warmQuery, timeout.Token);
warmReply = Received(await warmChannel.ReceiveAsync(timeout.Token), checked((ushort)(firstId + 2)));
await Task.Delay(quietMs, timeout.Token);
while (upstream.Client.Available > 0) { await upstream.ReceiveAsync(timeout.Token); latePeerDatagrams++; }
held = new {
    both_attached = bothAttached, after_first_timeout = afterFirst, before_release = beforeRelease,
    root_identity_stable = rootStable,
    task_map_before_release = mapBeforeRelease, queue_before_release = queueBeforeRelease,
    clocks = new { second_sent_ms = secondSent, first_reply_ms = firstReply, release_ms = released, second_reply_ms = secondReply },
    clients = new[] { clientA.Witness(), clientB.Witness(), warmChannel.Witness() },
};

