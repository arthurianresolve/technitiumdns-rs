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
double firstPeerMs = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
var peerQuery = Read(peerRequest.Buffer);
if (peerQuery.EDNS is null) throw new InvalidDataException("Initial retry diagnostic query lacks EDNS");
if (!peerRequest.RemoteEndPoint.Address.Equals(IPAddress.Loopback) || peerQuery.IsResponse ||
    peerQuery.Question.Count != 1 || !peerQuery.Question[0].Equals(question) || peerQuery.DnssecOk)
    throw new InvalidDataException("Deadline peer question differs");
// Both callers share the first send's time origin. Recheck after timer rounding.
TimeSpan secondDue = TimeSpan.FromMilliseconds(spec.GetProperty("second_delay_ms").GetInt32());
TimeSpan remaining;
while ((remaining = secondDue - Stopwatch.GetElapsedTime(start)) > TimeSpan.Zero)
    await Task.Delay((int)Math.Ceiling(remaining.TotalMilliseconds), timeout.Token);
double secondSent = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
await clientB.SendAsync(queryB, timeout.Token);
await Task.Delay(spec.GetProperty("attachment_observation_ms").GetInt32(), timeout.Token);
Task rootTask = PendingTask();
var bothAttached = WaiterInspector.Read(rootTask);
if (bothAttached.active_when_any != 2) throw new InvalidDataException("Both original callers did not attach");
var retryRequest = await upstream.ReceiveAsync(timeout.Token);
double retryPeerMs = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
var retryQuery = Read(retryRequest.Buffer);
if (!retryRequest.RemoteEndPoint.Address.Equals(IPAddress.Loopback) || retryQuery.IsResponse ||
    retryQuery.Question.Count != 1 || !retryQuery.Question[0].Equals(question) || retryQuery.EDNS is not null)
    throw new InvalidDataException("Retry diagnostic did not observe a plain request");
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
string responseOrder = spec.GetProperty("response_order").GetString()!;
if (responseOrder is not ("edns-before-plain" or "edns-after-plain"))
    throw new InvalidDataException("Unknown retry reply order");
var responseEvents = new List<object>();
int? afterLateEntries = null;
bool? afterLateRootCompleted = null;
double? afterLateObservedMs = null;
WaiterInspector.Observation? afterLateWaiters = null;
var lateRecord = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, ttl,
    new DnsARecordData(IPAddress.Parse(spec.GetProperty("late_answer").GetString()!)));
byte[] lateWire = Wire(new DnsDatagram(peerQuery.Identifier, true, DnsOpcode.StandardQuery,
    false, false, true, true, false, false, DnsResponseCode.NoError,
    peerQuery.Question, [lateRecord], udpPayloadSize: limit));
var pendingB = clientB.ReceiveAsync(timeout.Token);
async Task SendLateAsync()
{
    int sent = await upstream.SendAsync(lateWire, peerRequest.RemoteEndPoint, timeout.Token);
    double sentAt = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
    responseEvents.Add(new { kind = "late-edns", wire_hex = Convert.ToHexStringLower(lateWire),
        endpoint = peerRequest.RemoteEndPoint.ToString(), elapsed_ms = sentAt,
        sent_bytes = sent });
    await Task.Delay(spec.GetProperty("late_delay_ms").GetInt32(), timeout.Token);
    while (Stopwatch.GetElapsedTime(start).TotalMilliseconds - sentAt < spec.GetProperty("late_delay_ms").GetInt32())
        await Task.Delay(1, timeout.Token);
    afterLateEntries = checked((int)server.CacheZoneManager.TotalEntries);
    afterLateRootCompleted = rootTask.IsCompleted;
    if (!rootTask.IsCompleted) afterLateWaiters = WaiterInspector.Read(rootTask);
    afterLateObservedMs = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
}
if (responseOrder == "edns-before-plain")
{
    await SendLateAsync();
    if (pendingB.IsCompleted || afterLateEntries != 0 || afterLateWaiters?.active_when_any != 1)
        throw new InvalidDataException("Late EDNS changed the pending original retry");
}
double released = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
var answerRecord = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, ttl, new DnsARecordData(answerAddress));
var peerResponse = new DnsDatagram(retryQuery.Identifier, true, DnsOpcode.StandardQuery,
    false, false, true, true, false, false, DnsResponseCode.NoError, retryQuery.Question, [answerRecord], udpPayloadSize: 0);
responseWire = Wire(peerResponse);
int plainSent = await upstream.SendAsync(responseWire, retryRequest.RemoteEndPoint, timeout.Token);
responseEvents.Add(new { kind = "plain", wire_hex = Convert.ToHexStringLower(responseWire),
    endpoint = retryRequest.RemoteEndPoint.ToString(), elapsed_ms = Stopwatch.GetElapsedTime(start).TotalMilliseconds,
    sent_bytes = plainSent });
byte[] later = await pendingB;
double secondReply = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
replies = [Received(early, firstId), Received(later, checked((ushort)(firstId + 1)))];
if (responseOrder == "edns-after-plain") await SendLateAsync();
warmQuery = Ask(checked((ushort)(firstId + 2)));
await warmChannel.SendAsync(warmQuery, timeout.Token);
warmReply = Received(await warmChannel.ReceiveAsync(timeout.Token), checked((ushort)(firstId + 2)));
await Task.Delay(quietMs, timeout.Token);
while (upstream.Client.Available > 0) { await upstream.ReceiveAsync(timeout.Token); latePeerDatagrams++; }
held = new {
    peer_events = new[] {
        new { kind = "edns", wire_hex = Convert.ToHexStringLower(peerRequest.Buffer), endpoint = peerRequest.RemoteEndPoint.ToString(), elapsed_ms = firstPeerMs },
        new { kind = "plain", wire_hex = Convert.ToHexStringLower(retryRequest.Buffer), endpoint = retryRequest.RemoteEndPoint.ToString(), elapsed_ms = retryPeerMs },
    },
    response_endpoint = retryRequest.RemoteEndPoint.ToString(), response_order = responseOrder,
    response_events = responseEvents, after_late_cache_entries = afterLateEntries,
    after_late_root_completed = afterLateRootCompleted, after_late_waiters = afterLateWaiters,
    after_late_observed_ms = afterLateObservedMs,
    both_attached = bothAttached, after_first_timeout = afterFirst, before_release = beforeRelease,
    root_identity_stable = rootStable,
    task_map_before_release = mapBeforeRelease, queue_before_release = queueBeforeRelease,
    clocks = new { second_sent_ms = secondSent, first_reply_ms = firstReply, release_ms = released, second_reply_ms = secondReply },
    clients = new[] { clientA.Witness(), clientB.Witness(), warmChannel.Witness() },
};
