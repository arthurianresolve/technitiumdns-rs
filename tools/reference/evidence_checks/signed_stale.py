"""S05 signed stale replies and signature-expiry controls."""

import hashlib
import json
from compare import ROOT
from compare_resolver_signed_stale import (
    CONTROLS as RESOLVER_SIGNED_STALE_CONTROLS,
    validate_candidate as validate_signed_stale_candidate,
    validate_trials as validate_signed_stale_trials,
)
from compare_resolver_signed_stale_expiry import (
    CONTROLS as SIGNED_EXPIRY_CONTROLS,
    validate_normalized as validate_signed_expiry,
)


def verify(validation_provenance):
    s05 = ROOT / 'evidence/s05'
    signed_stale_inputs = (s05 / 'resolver-signed-stale-inputs.json').read_bytes()
    signed_stale_spec = json.loads(signed_stale_inputs)
    signed_stale_report = json.loads((s05 / 'resolver-signed-stale-reference.json').read_text())
    if (hashlib.sha256(signed_stale_inputs).hexdigest() != signed_stale_report['input_sha256']
            or signed_stale_report['provenance'] != validation_provenance
            or signed_stale_report['provenance']['observation_ms'] != signed_stale_spec['observation_ms']
            or signed_stale_report['controls_rejected'] != list(RESOLVER_SIGNED_STALE_CONTROLS)):
        raise ValueError('S05 signed stale observation record differs')
    validate_signed_stale_trials(signed_stale_report['trials'], signed_stale_spec)
    print('S05 original signed stale AD, RRSIG generation, cache expiry and peer activity match the locked trials.')
    expiry_inputs = (s05 / 'resolver-signed-stale-expiry-inputs.json').read_bytes()
    expiry_report_bytes = (s05 / 'resolver-signed-stale-expiry-reference.json').read_bytes()
    expiry_spec = json.loads(expiry_inputs)
    expiry_report = json.loads(expiry_report_bytes)
    expected_expiry_spec = dict(signed_stale_spec, first_id=24000, wait_before_refresh_ms=10200,
                                probe_after_ms=900, trials=[{'case': 'S05-STALE-002',
                                'scenario': 'stale_signature_expiry', 'validation': True,
                                'release': 'after_probe', 'refresh': 'secure'}])
    if (hashlib.sha256(expiry_inputs).hexdigest() != expiry_report['input_sha256']
            or expiry_spec != expected_expiry_spec
            or expiry_report['provenance'] != signed_stale_report['provenance']
            or expiry_report['controls_rejected'] != list(SIGNED_EXPIRY_CONTROLS)
            or len(expiry_report['processes']) != 2
            or len(set(expiry_report['processes'])) != 2
            or len(expiry_report['expiry_margins_seconds']) != 2
            or not all(type(margin) is int and margin >= 1 for margin in expiry_report['expiry_margins_seconds'])
            or len(expiry_report['trials']) != 1):
        raise ValueError('S05 signed expiry original observation provenance differs')
    validate_signed_expiry(expiry_report['trials'][0], expiry_spec)
    print('S05 original served a signature-expired stale A with AD and EDE before held refresh release; two processes agreed.')
    retry_inputs = (s05 / 'resolver-signed-stale-retry-inputs.json').read_bytes()
    retry_report_bytes = (s05 / 'resolver-signed-stale-retry-reference.json').read_bytes()
    retry_spec = json.loads(retry_inputs)
    retry_report = json.loads(retry_report_bytes)
    if (hashlib.sha256(retry_inputs).hexdigest()
            != '57a5346428d6dd475e34dae0cb9eada76aab22d075ba0c0c2fed1983915efb6d'
            or hashlib.sha256(retry_report_bytes).hexdigest()
            != '87e5529e213d2883ee1caf1ce97001391a4c4087ef9ff23fb3437523bc4e2d12'):
        raise ValueError('S05 signed stale nondefault retry fixture changed')
    expected_retry_spec = dict(signed_stale_spec, first_id=23900, expiry_reset_ttl=15)
    if (retry_spec != expected_retry_spec
            or retry_report['input_sha256'] != hashlib.sha256(retry_inputs).hexdigest()
            or retry_report['provenance'] != signed_stale_report['provenance']
            or retry_report['controls_rejected'] != signed_stale_report['controls_rejected']):
        raise ValueError('S05 signed stale nondefault retry provenance differs')
    validate_signed_stale_trials(retry_report['trials'], retry_spec)
    for original, retry in zip(signed_stale_report['trials'], retry_report['trials'], strict=True):
        normalized = json.loads(json.dumps(retry))
        if normalized['scenario'] != 'stale_valid':
            normalized['published']['ttl'] = signed_stale_spec['expiry_reset_ttl']
        for reply in normalized['replies']:
            if reply.pop('dnssec_ok', None) is not True:
                raise ValueError('S05 signed stale nondefault retry lost DNSSEC OK')
            reply['id'] -= retry_spec['first_id'] - signed_stale_spec['first_id']
            if normalized['scenario'] != 'stale_valid' and reply['ttl'] == retry_spec['expiry_reset_ttl']:
                reply['ttl'] = signed_stale_spec['expiry_reset_ttl']
        if normalized != original:
            raise ValueError(f"S05 signed stale nondefault retry changed {retry['scenario']} beyond retry timing")
    print('S05 original 15-second signed stale retry differs from the 10-second run only in failed-refresh timing and query IDs.')
    aaaa_inputs = (s05 / 'resolver-signed-stale-aaaa-inputs.json').read_bytes()
    aaaa_report_bytes = (s05 / 'resolver-signed-stale-aaaa-reference.json').read_bytes()
    aaaa_spec = json.loads(aaaa_inputs)
    aaaa_report = json.loads(aaaa_report_bytes)
    if (hashlib.sha256(aaaa_inputs).hexdigest()
            != '58f51d3f020705f9b627176bc946ea595e06bcda03c188f8d185d811dfe17de6'
            or hashlib.sha256(aaaa_report_bytes).hexdigest()
            != 'fe6bcf23437203ac7beb6aa65fae3758910f169e0fd61798b2265e02920d0af8'):
        raise ValueError('S05 signed stale AAAA fixture changed')
    expected_aaaa_spec = dict(signed_stale_spec, record_type=28, address='2001:db8::1',
                              replacement_address='2001:db8::2', first_id=24000,
                              trials=[dict(trial, scenario=trial['scenario'].replace('stale_', 'stale_aaaa_', 1))
                                      for trial in signed_stale_spec['trials']])
    if (aaaa_spec != expected_aaaa_spec
            or aaaa_report['input_sha256'] != hashlib.sha256(aaaa_inputs).hexdigest()
            or aaaa_report['provenance'] != signed_stale_report['provenance']
            or aaaa_report['controls_rejected'] != signed_stale_report['controls_rejected']):
        raise ValueError('S05 signed stale AAAA provenance differs')
    validate_signed_stale_trials(aaaa_report['trials'], aaaa_spec)
    if any(reply.get('dnssec_ok') is not True for trial in aaaa_report['trials']
           for reply in trial['replies']):
        raise ValueError('S05 signed stale AAAA reply lost DNSSEC OK')
    print('S05 original signed AAAA stale prime, refresh, failed-refresh reset and warm reads match all three independent trials.')
    signed_stale_candidate = json.loads((s05 / 'resolver-spike-signed-stale.json').read_text())
    validate_signed_stale_candidate(signed_stale_candidate, signed_stale_report['trials'], signed_stale_spec)
    print('S05 recorded Hickory signed stale replies agree with the original capture and the expiry control.')
