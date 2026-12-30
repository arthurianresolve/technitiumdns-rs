"""Replay the source-bound native HTTPS FIN cohort without granting acceptance."""

import hashlib
import json
from pathlib import Path

from compare_native_doh_fin import verify as verify_cohort
from compare_policy_lists import require

ROOT = Path(__file__).resolve().parents[2]
COHORT = ROOT / 'evidence/s05/native-doh-fin-ca372bd6'
PINS = {'execution.json': '4505e1ceb37bb86c6eff2a8d8d2904d6c61d930a5693bf354c741a42768908ad', 'reference.json': 'b2cbf4ef225b1601329ae037b0b720031e59a6a8f04b4f1f8b687e6f6f6f3b4b', 'comparison.json': '27e163c300c46071e6e8c09255852416e1a81d0c27de9a1ff34011471d0889b7'}
CORRECTED = ROOT / 'evidence/s05/native-doh-fin-43209121'
CORRECTED_PINS = {'execution.json': '3d28f1a83eb99827d15d645ce1793acc73870b93196866387e2bfd66aded2850', 'reference.json': '9e37733b11308ab0f939528de898ec5dddcd589e275f48c5491681c2e46ae63e', 'comparison.json': 'cd889d439a91199559326f986d334e46a29395a802f869e08e8be70eaaf9ff8e'}

BODY_CORRECTED = ROOT / 'evidence/s05/native-doh-fin-1e94fd09'
BODY_CORRECTED_PINS = {'execution.json': 'fa731bb6f267bcdcd147b099cfee54dfc8e2c19c46ccbf8e7ff5bbb2b6c367d5', 'reference.json': '9e37733b11308ab0f939528de898ec5dddcd589e275f48c5491681c2e46ae63e', 'comparison.json': 'ff021d7aa13b968671721f9db7229b825ee7e6ff52f5564c2e2376552371dc3e'}

PRE_FEED_REFRESH = ROOT / 'evidence/s05/native-doh-fin-7547fce7'
PRE_FEED_REFRESH_PINS = {'execution.json': '37aba08c6074dfd74cd1b6064d7d6c1eb7e013b3b72529af44a34dc8a98b4cd3', 'reference.json': '3823cefb63d8fa00c2b99a4001044cdf6df671dd358acc7f70affe6f5a5a1a24', 'comparison.json': 'ff021d7aa13b968671721f9db7229b825ee7e6ff52f5564c2e2376552371dc3e'}

PRE_FEED_REGISTRY = ROOT / 'evidence/s05/native-doh-fin-8bc1440b'
PRE_FEED_REGISTRY_PINS = {'execution.json': '8d01d28a9e8ebc458efb450271e3cdb90d36724c19eb391a035c538194d84ca7', 'reference.json': 'b6546311f68597fbbb140a65016a7a9dd118d5adf0f4f578a6036a97ebb3c54b', 'comparison.json': 'ff021d7aa13b968671721f9db7229b825ee7e6ff52f5564c2e2376552371dc3e'}

PRE_UDP_REFRESH = ROOT / 'evidence/s05/native-doh-fin-a270ccb1'
PRE_UDP_REFRESH_PINS = {'execution.json': '198acca70436796288a37a729de4ee4826c29d4b2d0b474149b1a55a74d29a3d', 'reference.json': 'd419c50ab16e65a4b664fdc2762f3b19ddf33cacdda69ca759b87bd7a962e998', 'comparison.json': 'ff021d7aa13b968671721f9db7229b825ee7e6ff52f5564c2e2376552371dc3e'}

PRE_DNSCRYPT_OWNERSHIP = ROOT / 'evidence/s05/native-doh-fin-78a77061'
PRE_DNSCRYPT_OWNERSHIP_PINS = {'execution.json': 'dd14faf650d24fe6055d3ff1992b0dbca8469574f24be110a1205b2b36be8292', 'reference.json': '7ee869d05ff1583824e7e60f21e554b098ef18520763dfa10e6eb1f58cb3c12a', 'comparison.json': 'ff021d7aa13b968671721f9db7229b825ee7e6ff52f5564c2e2376552371dc3e'}

PRE_UDP_SUPPLEMENT = ROOT / 'evidence/s05/native-doh-fin-ace40ca6'
PRE_UDP_SUPPLEMENT_PINS = {'execution.json': '53db89d7576117dba7a676779651b9e777d63286f386c232fda529148b2bfbf8', 'reference.json': '99dabb8b28ed0ff8fbb79fab015630ecee8986f5b07c890b9d0bce10acbae187', 'comparison.json': 'ff021d7aa13b968671721f9db7229b825ee7e6ff52f5564c2e2376552371dc3e'}

PRE_PERSISTENCE = ROOT / 'evidence/s05/native-doh-fin-cfa9daa8'
PRE_PERSISTENCE_PINS = {'execution.json': 'fb87730d9b3e0ead1ef6fe81a361c2989b0beb40ce0381ee6f1149afd91f3e76', 'reference.json': 'd88ccd421757e8088e9f8829a879fab264d7750f629229fcb24a5245678a7e37', 'comparison.json': 'ff021d7aa13b968671721f9db7229b825ee7e6ff52f5564c2e2376552371dc3e'}

PRE_NATIVE_QUIC = ROOT / 'evidence/s05/native-doh-fin-9734126f'
PRE_NATIVE_QUIC_PINS = {'execution.json': 'a5608b8fe4504d5cb155892164faee733c60efe49cd2e60343d694636a63396b', 'reference.json': 'be8faecb5874f3af1c7575f3ca16c76deafdef384707c741195d14fb9749c218', 'comparison.json': 'ff021d7aa13b968671721f9db7229b825ee7e6ff52f5564c2e2376552371dc3e'}

PRE_REPORT_TEST = ROOT / 'evidence/s05/native-doh-fin-977b4c15'
PRE_REPORT_TEST_PINS = {'execution.json': 'bd003898dbbed7a269874c8ea3c9540578fc7f5e28d60c206dfa467e38590bdc', 'reference.json': '37892e6e8b7e7723aedf998367918edc1898e1a2f22c85471b9446f23fdbf81a', 'comparison.json': 'ff021d7aa13b968671721f9db7229b825ee7e6ff52f5564c2e2376552371dc3e'}

PRE_POLICY_REFRESH = ROOT / 'evidence/s05/native-doh-fin-5d078e1b'
PRE_POLICY_REFRESH_PINS = {'execution.json': '4ed516f8b41940f517892811583edac64664030bbfc64a0e30f20965f939b4ba', 'reference.json': 'd3c353fbd045f2da2d0d0da5541cb824fbbea6991be78e9b1ae61ea369ac26d3', 'comparison.json': 'ff021d7aa13b968671721f9db7229b825ee7e6ff52f5564c2e2376552371dc3e'}

PRE_INDEXED_CACHE = ROOT / 'evidence/s05/native-doh-fin-040f5988'
PRE_INDEXED_CACHE_PINS = {'execution.json': '3dc0f717385c0b152ea099156f79a4223f7de623a46146ee40239bec4291faa9', 'reference.json': 'b9e32728775edd1d19f3cb5c9420a13b22d85b804ba6a72992660deab4f39e34', 'comparison.json': 'ff021d7aa13b968671721f9db7229b825ee7e6ff52f5564c2e2376552371dc3e'}
PRE_DESTINATION_REFRESH = ROOT / 'evidence/s05/native-doh-fin-3972c64f'
PRE_DESTINATION_REFRESH_PINS = {'execution.json': '9dfcd51e52b938e6bf54be9d59314de96ebb9d9fe839d965d79d1be42d001011', 'reference.json': 'a2769aaf54b295985f645cd6971462805f3eefa1305b5b230476dae1ce3f244a', 'comparison.json': 'ff021d7aa13b968671721f9db7229b825ee7e6ff52f5564c2e2376552371dc3e'}
CURRENT = ROOT / 'evidence/s05/native-doh-fin-71730e5f'
CURRENT_PINS = {'execution.json': '9f7c941949fe263d4ce27e8ab875d930033d12bace9269563107a47d2ca2b588', 'reference.json': '688e4f73743c17b3c9ee29e8f52b25ad5d7fcb325a7ac1865fc280df10bdd029', 'comparison.json': 'ff021d7aa13b968671721f9db7229b825ee7e6ff52f5564c2e2376552371dc3e'}


def verify_publication(cohort, pins, *, current):
    for name, digest in pins.items():
        require(hashlib.sha256((cohort / name).read_bytes()).hexdigest() == digest,
                f'native FIN publication digest differs: {name}')
    result = verify_cohort(cohort, current=current)
    require(result == json.loads((cohort / 'comparison.json').read_bytes()),
            'native FIN comparison differs')
    return result


def require_corrected_origin(result):
    require(len(result['upstream_comparisons']) == 4,
            'native HTTPS origin comparison set differs')
    for row in result['upstream_comparisons']:
        require(set(row['original_authorities']) == set(row['rust_authorities'])
                == {'peer.lab.example.com:8854'},
                'native HTTPS non-default origin authority differs')


def verify_corrected(*, current=True):
    result = verify_publication(CORRECTED, CORRECTED_PINS, current=current)
    require_corrected_origin(result)
    return result


def require_no_body_replay(result):
    require_corrected_origin(result)
    for row in result['upstream_comparisons']:
        require(row['original_posts'] == row['rust_posts'] == 4
                and row['original_fin_commands'] == row['rust_fin_commands'] == 1,
                'native FIN body replay remains')


def verify_body_corrected(*, current=True):
    result = verify_publication(BODY_CORRECTED, BODY_CORRECTED_PINS, current=current)
    require_no_body_replay(result)
    return result


def verify(*, current=True):
    historical = verify_publication(COHORT, PINS, current=False)
    if current:
        verify_corrected(current=False)
        verify_body_corrected(current=False)
        require_no_body_replay(verify_publication(PRE_FEED_REFRESH, PRE_FEED_REFRESH_PINS, current=False))
        require_no_body_replay(verify_publication(PRE_FEED_REGISTRY, PRE_FEED_REGISTRY_PINS, current=False))
        require_no_body_replay(verify_publication(PRE_UDP_REFRESH, PRE_UDP_REFRESH_PINS, current=False))
        require_no_body_replay(verify_publication(PRE_DNSCRYPT_OWNERSHIP, PRE_DNSCRYPT_OWNERSHIP_PINS, current=False))
        require_no_body_replay(verify_publication(PRE_UDP_SUPPLEMENT, PRE_UDP_SUPPLEMENT_PINS, current=False))
        require_no_body_replay(verify_publication(PRE_PERSISTENCE, PRE_PERSISTENCE_PINS, current=False))
        require_no_body_replay(verify_publication(PRE_NATIVE_QUIC, PRE_NATIVE_QUIC_PINS, current=False))
        require_no_body_replay(verify_publication(PRE_REPORT_TEST, PRE_REPORT_TEST_PINS, current=False))
        require_no_body_replay(verify_publication(PRE_POLICY_REFRESH, PRE_POLICY_REFRESH_PINS, current=False))
        require_no_body_replay(verify_publication(PRE_INDEXED_CACHE, PRE_INDEXED_CACHE_PINS, current=False))
        require_no_body_replay(verify_publication(PRE_DESTINATION_REFRESH, PRE_DESTINATION_REFRESH_PINS, current=False))
        result = verify_publication(CURRENT, CURRENT_PINS, current=True)
        require_no_body_replay(result)
        return result
    return historical


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
