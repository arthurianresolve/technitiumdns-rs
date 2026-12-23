"""Verify actual original caller continuations and unchanged common-input behavior."""

import hashlib
import ipaddress
import json
import re
import subprocess

import original_waiter_lifecycle as case
from compare_policy_lists import require

FOLDER = case.ROOT / 'evidence/s05/original-waiter-lifecycle'
GROUP_SHA = '05dc45c574a7c90a3998bbe50f78fee8ab03ad1bb2c6b7cd2b3545881737692f'
CALIBRATION = dict(zero=0, one=1, two=2, after_deadline=1, completed_rejected=True, unknown_rejected=True)


def digest(value):
    return type(value) is str and re.fullmatch('[a-f0-9]{64}', value) is not None


def query_sha(index):
    original = json.loads((case.ROOT / case.spec()['parents']['client_packets']['path']).read_bytes())
    wire = bytes.fromhex(original['client_queries_hex'][0])
    ident = case.parent.EXPECTED_INPUT['first_id'] + index
    return hashlib.sha256(ident.to_bytes(2, 'big') + wire[2:]).hexdigest()


def reply(value, index):
    data = case.parent.EXPECTED_INPUT
    wire = bytes.fromhex(value['wire_hex'])
    flags, (answers, _, _) = case.parent.dns_packet(wire, data['name'], data['first_id'] + index, response=True)
    typed = case.parent.reply(value, data['name'], data['first_id'] + index, data['answer'], data['ttl'])
    require(len(answers) == 1, 'original waiter did not return one answer')
    return typed | dict(id=data['first_id'] + index, flags=flags, ttl=answers[0].ttl,
                        reply_sha256=hashlib.sha256(wire).hexdigest())


def normalize(header, raw, role, count):
    data = case.parent.EXPECTED_INPUT
    case.parent.header_matches(header, data)
    require(len(raw) == 1, 'original waiter raw trial missing')
    row, = raw
    require(re.fullmatch(r'127\.0\.0\.1:[0-9]+', row['peer_requester']) is not None,
            'original waiter peer source differs')
    require(len(row['client_queries']) == len(row['replies']) == count, 'original waiter caller missing')
    client = []
    for index, (query, response) in enumerate(zip(row['client_queries'], row['replies'], strict=True)):
        wire = bytes.fromhex(query)
        case.parent.query(wire, data['name'], data['first_id'] + index, data['udp_limit'])
        client.append(reply(response, index) | dict(query_sha256=hashlib.sha256(wire).hexdigest()))
    case.parent.query(bytes.fromhex(row['warm_query_hex']), data['name'], data['first_id'] + count, data['udp_limit'])
    warm = reply(row['warm_reply'], count) | dict(query_sha256=hashlib.sha256(bytes.fromhex(row['warm_query_hex'])).hexdigest())
    peer_query, peer_reply = [bytes.fromhex(row[k]) for k in ('peer_query_hex', 'peer_response_hex')]
    peer_id = int.from_bytes(peer_query[:2], 'big')
    case.parent.query(peer_query, data['name'], peer_id, data['udp_limit'], peer=True)
    flags, (answers, authority, additions) = case.parent.dns_packet(peer_reply, data['name'], peer_id, response=True)
    require(flags == 0x8180 and len(answers) == 1 and not authority and len(additions) == 1 and
            answers[0].kind == 1 and answers[0].ttl == data['ttl'] and
            answers[0].data == ipaddress.ip_address(data['answer']).packed and additions[0].kind == 41 and additions[0].data == b'',
            'original waiter independent peer response differs')
    common = None
    if count == 3:
        common = case.parent.validate_run((header, raw), data) == json.loads(
            (case.ROOT / case.spec()['parents']['reference']['path']).read_bytes())['comparison']
    return dict(held=row['held'], client=client, warm=warm, common_parent_equal=common,
                peer=dict(query_sha256=hashlib.sha256(peer_query).hexdigest(), reply_sha256=hashlib.sha256(peer_reply).hexdigest()),
                post={k: row[k] for k in ('late_peer_datagrams', 'tasks_after', 'queue_after', 'cache_entries')})


def validate_observation(row):
    count, role, value = row['callers'], row['role'], row['observation']
    held = value['held']; direct = held.get('observed_waiters')
    require(all(type(held[k]) is int for k in ('task_map_count', 'queue_count', 'client_sockets_without_reply')) and
            type(held['additional_peer_datagrams']) is bool and
            all(type(v) is int for v in value['post'].values()), 'original waiter measured counts missing or mistyped')
    require(type(held['elapsed_ms']) is int and 140 <= held['elapsed_ms'] <= 1150, 'original waiter hold outside bound')
    expected = dict(task_map_count=1, queue_count=0, client_sockets_without_reply=count,
                    additional_peer_datagrams=False, elapsed_ms=held['elapsed_ms'])
    if role == 'observer':
        require(direct == dict(task_status='WaitingForActivation', continuation_shape='single' if count == 1 else 'list',
                               active_when_any=count, each_first_task_is_root=True, each_delay_is_pending=True) and
                type(direct['active_when_any']) is int and direct['each_first_task_is_root'] is True and
                direct['each_delay_is_pending'] is True, 'original waiter pending continuation identity/count differs')
        expected['observed_waiters'] = direct
    require(held == expected, 'original waiter task/queue/transport state differs')
    require(len(value['client']) == count, 'original waiter client outcome missing')
    for index, response in enumerate([*value['client'], value['warm']]):
        require(all(type(response[k]) is int for k in ('id', 'rcode', 'flags', 'ttl', 'answer_count', 'authority_count', 'additional_count')),
                'original waiter reply counters mistyped')
        require(response == dict(kind='response', rcode=0, address='192.0.2.73', answer_count=1, authority_count=0,
                                  additional_count=1, id=32500 + index, flags=0x8180, ttl=response['ttl'],
                                  reply_sha256=response['reply_sha256'], query_sha256=query_sha(index)) and
                type(response['ttl']) is int and 58 <= response['ttl'] <= 60 and digest(response['reply_sha256']),
                'original waiter client input, reply, TTL or work differs')
    require(value['common_parent_equal'] is (True if count == 3 else None), 'original waiter independent common control differs')
    require(set(value['peer']) == {'query_sha256', 'reply_sha256'} and all(digest(v) for v in value['peer'].values()) and
            value['post'] == dict(late_peer_datagrams=0, tasks_after=0, queue_after=0, cache_entries=1),
            'original waiter peer work or cleanup differs')


def validate(record):
    frozen = case.spec(); build = record['build']; commit = build['source_commit']
    require((record['schema'], record['case'], record['schedule']) == (1, frozen['case'], frozen['schedule']),
            'original waiter campaign identity differs')
    require(re.fullmatch('[a-f0-9]{40}', commit) is not None and build['source_sha256'] == case.source(commit, current=False),
            'original waiter source inventory differs')
    original = subprocess.check_output(['git', 'show', f'{commit}:{case.BASE}'], cwd=case.ROOT, text=True)
    require(build['runner_source_sha256'] == hashlib.sha256(case.runner_source(original).encode()).hexdigest() and
            all(digest(build[k]) for k in ('runner_dll_sha256', 'legacy_dll_sha256', 'build_log_sha256')) and
            build['dotnet_sdk'] == '10.0.405', 'original waiter observer or build identity differs')
    parent = json.loads((case.ROOT / frozen['parents']['reference']['path']).read_bytes())
    case.parent.validate_reference(parent)
    require(build['reference_pins'] == parent['provenance'] and build['legacy_dll_sha256'] == parent['provenance']['runner_dll_sha256'],
            'original waiter legacy control substituted')
    require([(r['role'], r['callers'], r['repeat']) for r in record['results']] == case.profiles(), 'original waiter profile missing')
    ids, corelibs = set(), set()
    for row in record['results']:
        pid, header = row['process'], row['header']
        require(type(row['callers']) is int and type(pid) is int and pid > 0 and pid not in ids and header['process'] == pid and row['isolated_loopback'] is True and
                digest(row['raw_sha256']), 'original waiter process reused or provenance missing')
        ids.add(pid)
        # Header values are exported only after the raw namespace/assembly checks.
        baseline = parent['process_headers'][0]
        for key in ('runtime', 'culture', 'assemblies', 'path', 'case_id', 'peer_observer_control',
                    'processors', 'active_limit', 'queue_limit', 'hold_ms', 'quiet_ms'):
            require(header[key] == baseline[key], 'original waiter runtime/settings/assemblies differ')
        if row['role'] == 'observer':
            require(header['waiter_calibration'] == CALIBRATION and digest(header['corelib']['sha256']) and
                    header['runner_sha256'] == build['runner_dll_sha256'] and
                    header['corelib']['identity'].startswith('System.Private.CoreLib, Version=10.0.0.0,'),
                    'original waiter runtime counter calibration differs')
            require(all(type(header['waiter_calibration'][key]) is int for key in ('zero', 'one', 'two', 'after_deadline')) and
                    all(type(header['waiter_calibration'][key]) is bool for key in ('completed_rejected', 'unknown_rejected')),
                    'original waiter calibration count or rejection missing/mistyped')
            corelibs.add(header['corelib']['sha256'])
        validate_observation(row)
    require(len(corelibs) == 1, 'original waiter runtime observer layout changed between processes')
    return len(ids)


def verify(folder=FOLDER):
    from reviewed_evidence import verify_group
    require(GROUP_SHA is not None, 'original waiter campaign not qualified')
    verify_group(case.ROOT, [folder / 'inputs.json', folder / 'report.json'], GROUP_SHA, 'original waiter continuations')
    return validate(json.loads((folder / 'report.json').read_bytes()))


if __name__ == '__main__':
    print(verify(), 'original waiter processes, actual continuations and common-input controls verified.')
