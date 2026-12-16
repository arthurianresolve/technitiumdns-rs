"""Compare pinned original UDP forwarding with the standalone candidate adapter."""
import hashlib
import json

from compare import ROOT
from compare_resolver_validation import validate_trials
from reviewed_evidence import check_forwarded_validation


def compare(original, candidate, inputs, original_digest, candidate_digest):
    validate_trials(original['trials'], inputs)
    check_forwarded_validation(candidate)
    rows = []
    for reference, adapter in zip(original['trials'], candidate['trials'], strict=True):
        if (reference['scenario'], reference['validation']) != (adapter['scenario'], adapter['validation']):
            raise ValueError('forwarded validation trial identity differs')
        replies = reference['replies']
        counts = [reply['peer_queries'] for reply in replies]
        reference_counts = [counts[0], counts[1] - counts[0], counts[2] - counts[1]]
        candidate_counts = [len(adapter[f'{phase}_queries']) for phase in
                            ('cold', 'warm', 'checking_disabled')]
        reference_ede = [[entry['code'] for entry in reply['ede']] for reply in replies]
        candidate_ede = [[adapter[phase]['ede']] if adapter[phase]['ede'] is not None else []
                         for phase in ('cold', 'warm', 'checking_disabled')]
        original_cd = sorted({query['cd'] for query in reference['peer']})
        adapter_cd = sorted({query['cd'] for query in adapter['cold_queries']})
        original_signatures = [len(reply['signatures']) for reply in replies]
        adapter_signatures = [adapter[phase]['signatures'] for phase in
                              ('cold', 'warm', 'checking_disabled')]
        differences = []
        if reference_counts != candidate_counts:
            differences.append('peer_query_counts')
        if reference_ede != candidate_ede:
            differences.append('diagnostics')
        if original_cd != adapter_cd:
            differences.append('upstream_cd')
        if original_signatures != adapter_signatures:
            differences.append('signatures')
        rows.append({
            'scenario': reference['scenario'], 'validation': reference['validation'],
            'original': {
                'client_rcodes': [reply['rcode'] for reply in replies],
                'client_ad': [reply['ad'] for reply in replies],
                'client_ede': reference_ede,
                'client_signatures': original_signatures,
                'peer_queries_by_phase': reference_counts,
                'upstream_cd': original_cd,
            },
            'adapter': {
                'outcomes': [adapter[phase]['validation_error'] or adapter[phase]['proof']
                             for phase in ('cold', 'warm', 'checking_disabled')],
                'observed_ede': candidate_ede,
                'observed_signatures': adapter_signatures,
                'peer_queries_by_phase': candidate_counts,
                'upstream_cd': adapter_cd,
            },
            'measured_differences': differences,
            'unverified': ['candidate_client_reply'],
        })
    return {'case': 'S05-FORWARD-002', 'reference_sha256': original_digest,
            'adapter_sha256': candidate_digest, 'trials': rows}


def load_report():
    folder = ROOT / 'evidence/s05'
    inputs = json.loads((folder / 'resolver-validation-inputs.json').read_bytes())
    original_bytes = (folder / 'resolver-validation-reference.json').read_bytes()
    candidate_bytes = (folder / 'resolver-spike-forwarded-validation.json').read_bytes()
    return compare(json.loads(original_bytes), json.loads(candidate_bytes), inputs,
                   hashlib.sha256(original_bytes).hexdigest(),
                   hashlib.sha256(candidate_bytes).hexdigest())


if __name__ == '__main__':
    print(json.dumps(load_report(), indent=2))
