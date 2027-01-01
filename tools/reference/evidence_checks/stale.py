"""S05 unsigned stale answers, referral publication and recovery."""

import hashlib
import json
from compare import ROOT
from replay_stale_referral_recovery import verify_recovery
from observe_stale_referral_cache import verify_record as verify_stale_referral_cache_record
from reviewed_evidence import ARCHIVED_STALE_REFERRAL_REPLAY, ARCHIVED_S05_RUNTIME, verify_group
from replay_native_stale_referral import compare_independent as compare_native_stale_referral
from compare_resolver_stale import (
    CONTROLS as RESOLVER_STALE_CONTROLS,
    validate_candidate as validate_stale_candidate,
    validate_trials as validate_stale_trials,
)
from compare_resolver_stale_referral import validate_reference as validate_stale_referral_reference
from runtime_source import same_runtime_source
from .sources import verify_historical_source, verify_pre_positive_pair


def verify(expected, reply_provenance):
    s05 = ROOT / 'evidence/s05'
    stale_inputs = (s05 / 'resolver-stale-inputs.json').read_bytes()
    stale_spec = json.loads(stale_inputs)
    stale_report = json.loads((s05 / 'resolver-stale-reference.json').read_text())
    stale_provenance = stale_report['provenance']
    stale_assemblies = stale_provenance['assemblies']
    if (hashlib.sha256(stale_inputs).hexdigest() != stale_report['input_sha256']
            or stale_provenance['culture'] != 'en-US' or stale_provenance['runtime'] != reply_provenance['runtime']
            or stale_provenance['quiet_window_ms'] != stale_spec['quiet_window_ms']
            or stale_report['controls_rejected'] != list(RESOLVER_STALE_CONTROLS)):
        raise ValueError('S05 stale refresh observation record differs')
    if len(stale_assemblies) != len(expected) or {
        row['identity'].split(', ', 1)[0]: row['sha256'] for row in stale_assemblies
    } != expected:
        raise ValueError('S05 stale refresh assembly identity mismatch')
    validate_stale_trials(stale_report['trials'], stale_spec)
    print('S05 original stale refresh order, reply data and effective cache expiry agree with the captured trials.')
    stale_candidate = json.loads((s05 / 'resolver-spike-stale.json').read_text())
    validate_stale_candidate(stale_candidate, stale_report['trials'], stale_spec)
    print('S05 unsigned stale replies agree with the reference. Both adapter cache states and peer traces match the reviewed trials.')

    stale_referral_input_path = s05 / 'resolver-stale-referral-inputs.json'
    stale_referral_report_path = s05 / 'resolver-stale-referral-reference.json'
    stale_referral_input_bytes = stale_referral_input_path.read_bytes()
    validate_stale_referral_reference(
        json.loads(stale_referral_report_path.read_bytes()),
        json.loads(stale_referral_input_bytes), stale_referral_input_bytes)
    verify_group(ROOT, [stale_referral_input_path, stale_referral_report_path],
                 '55843d15990fd519e09d5db94fd086fb08fbc7a3edc88fcf9bfe3d1f7a70fd38',
                 'S05 original stale-referral reference')
    print('S05 pinned NS-only stale refresh replaced the old stale A with empty NOERROR; eight controls rejected.')
    historical_stale_referral_paths = [
        s05 / 'resolver-stale-referral-daemon-candidate-a.json',
        s05 / 'resolver-stale-referral-daemon-candidate-b.json',
    ]
    verify_group(ROOT, historical_stale_referral_paths,
                 '589b3cf884492da691941caac8827759df1d47b8d2590d2b3446cd2028b1a457',
                 'S05 historical native stale-referral Rust daemon replay')
    historical_stale_referral = [json.loads(path.read_bytes())
                                 for path in historical_stale_referral_paths]
    for report in historical_stale_referral:
        verify_historical_source(report['provenance'], 'S05 historical stale-referral')
    if historical_stale_referral[0]['process_id'] == historical_stale_referral[1]['process_id']:
        raise ValueError('S05 historical stale-referral process identity reused')
    stale_referral_historical_current_paths = [
        s05 / 'resolver-stale-referral-daemon-current-a.json',
        s05 / 'resolver-stale-referral-daemon-current-b.json',
    ]
    compare_native_stale_referral(*stale_referral_historical_current_paths,
                                  require_current=False)
    stale_referral_historical_reports = [json.loads(path.read_bytes())
                                         for path in stale_referral_historical_current_paths]
    for report in stale_referral_historical_reports:
        verify_historical_source(report['provenance'], 'S05 historical native stale-referral replay')
    if stale_referral_historical_reports[0]['process_id'] == stale_referral_historical_reports[1]['process_id']:
        raise ValueError('S05 historical native stale-referral process identity reused')
    verify_group(ROOT, stale_referral_historical_current_paths,
                 '5049379844a48697a7646c5e9c55d862f277954c4d5bf9bba8fdfcf1874ad2c5',
                 'S05 historical native stale-referral Rust daemon replay')
    stale_referral_current_paths = [
        s05 / 'resolver-stale-referral-daemon-current-e61150d-a.json',
        s05 / 'resolver-stale-referral-daemon-current-e61150d-b.json',
    ]
    compare_native_stale_referral(*stale_referral_current_paths, require_current=False)
    stale_referral_reports = [json.loads(path.read_bytes())
                              for path in stale_referral_current_paths]
    if stale_referral_reports[0]['process_id'] == stale_referral_reports[1]['process_id']:
        raise ValueError('S05 current native stale-referral process identity reused')
    current_stale_referral = stale_referral_reports[0]
    if any((report['result'] != current_stale_referral['result']
            or report['reference_comparison'] != current_stale_referral['reference_comparison'])
           for report in [*historical_stale_referral,
                          *stale_referral_historical_reports]):
        raise ValueError('S05 current stale-referral outcomes differ from earlier replay')
    verify_pre_positive_pair([
        s05 / 'resolver-stale-referral-daemon-current-pre-positive-ede-a.json',
        s05 / 'resolver-stale-referral-daemon-current-pre-positive-ede-b.json',
    ], '8c69bf8f8e4e1e262eec55a1adf8e0029d8856f587097d76cb22b2abcf9eef5c',
        'S05 pre-positive-EDE stale-referral pair', current_stale_referral, 'result')
    print('S05 e61150d stale-referral daemon replay retains the A with EDE 3 in two source-bound processes; six controls rejected. This replay is historical at the current candidate; original empty NOERROR remains a pending deviation.')
    stale_referral_cache_path = s05 / 'resolver-stale-referral-cache-e61150d.json'
    stale_referral_cache = json.loads(stale_referral_cache_path.read_bytes())
    verify_group(ROOT, [stale_referral_cache_path],
                 '3fc3dc32fdf112fe01f0e7bab4e3bb9f688f4b9bf5e8f10b295176a067ba1e28',
                 'S05 historical stale-referral cache publication observation')
    verify_stale_referral_cache_record(stale_referral_cache, require_current=False,
                                       observer_commit='0438c84d67497afbd896f894a9d33f807e7d791d')
    print('S05 e61150d disposable stale-referral observer confirms retained cache and retry state; instrumented wire outcomes match the stock daemon pair. This observer is historical at the current candidate.')

    def stale_cache_state(record):
        return [{key: value for key, value in snapshot.items() if key != 'pid'}
                for snapshot in record['runs'][0]['snapshots']]


    archived_s05_short = ARCHIVED_S05_RUNTIME[:7]
    for revision, expected_digest in [
            ('356b477', '979d84fb9065bfec7d974783f73e93d0287a4b5814b5d8bfc2ea8563f99ac563'),
            ('4dfe4c3', '394766683a95e535323173027b3b293e51a0ef0273dc8dbbcb3fec647f8965e2'),
            ('baad7c8', '2ddd7c5b6a4fe94d67f40264c36a16315db3743e1d518b9068c30cb1108d4180'),
            ('9f3b9e2', '7ef42d58bfb1c01162ef1a4b429f8d742ee6d639886149366048579023d0865a'),
            ('023c40b', '1d90d4252e8f4e01357d131cc386cdd07c34136a63867e238ac4b63a5440436a'),
            ('72ac421', '1da28102c01657bb7f5a58a59a6decaee64d6498a5e0ca617ce7f15448439990'),
            (archived_s05_short, '23284de53c95af3ced30d0b8bcd6ad699b284bcefaa43a46fc766865dce44c20'),
            ('37ae958', 'a1dd9e487a15629b81b648812ba0565278d5970e9d687086ea1d5533bdd2fd0d')]:
        path = s05 / f'resolver-stale-referral-cache-{revision}.json'
        verify_group(ROOT, [path], expected_digest, f'S05 {revision} stale-referral cache publication')
        record = json.loads(path.read_bytes())
        verify_stale_referral_cache_record(record, require_current=False)
        if stale_cache_state(record) != stale_cache_state(stale_referral_cache):
            raise ValueError(f'S05 {revision} stale-referral cache publication state changed')
        for run in ('a', 'b'):
            stock_path = s05 / f'resolver-stale-referral-daemon-current-{revision}-{run}.json'
            if json.loads(stock_path.read_bytes())['result'] != current_stale_referral['result']:
                raise ValueError(f'S05 {revision} stale-referral client or peer outcome changed')
    print('S05 stale-referral stock and observer pairs through 37ae958 retain earlier client, peer and cache publication outcomes.')

    for revision, expected_digest in [
            ('9f3b9e2', 'ed057002db918bdfd2684fdd8b523c9d99e6a7c6703b32c59f16269b4022d1a5'),
            ('023c40b', '8b040552f6280544037d52f22816f6bd4883f9a2fa793856ed8b27e6159ccb76'),
            ('72ac421', 'a4acf5878b7bf655bac487f770b1cda36be0a7d7f784376a54d02dd98c70e10b'),
            (archived_s05_short, 'da48905ffb06fcafe85b688e59d468d14feaba05feea60725e8e284c26aef1ef'),
            ('37ae958', '29bc0eb869cb24fca2c87e33bb40b970791a0efef2b03509c19c30ecd39d6788')]:
        recovery_path = s05 / f'resolver-stale-referral-recovery-{revision}.json'
        verify_group(ROOT, [recovery_path], expected_digest, 'S05 stale-referral deadline recovery')
        publication = json.loads((s05 / f'resolver-stale-referral-cache-{revision}.json').read_bytes())
        stock = json.loads((s05 / publication['reports'][2]['path']).read_bytes())
        verify_recovery(json.loads(recovery_path.read_bytes()), publication, stock['provenance']['daemon_executable_sha256'])
    print('S05 stale-referral recovery verified both deadline orders on the stock and instrumented executables.')

    stale_referral_f516_paths = [
        s05 / 'resolver-stale-referral-daemon-current-f516029-a.json',
        s05 / 'resolver-stale-referral-daemon-current-f516029-b.json',
    ]
    compare_native_stale_referral(*stale_referral_f516_paths, require_current=False)
    stale_referral_f516_publication_path = s05 / 'resolver-stale-referral-cache-f516029.json'
    stale_referral_f516_publication = json.loads(stale_referral_f516_publication_path.read_bytes())
    verify_group(ROOT, [stale_referral_f516_publication_path],
                 'b14ecb0974e7631cc725ad2b33c5bf7876bfd068341dd0573708df506e8c33d9',
                 'S05 current stale-referral cache publication at f516029')
    verify_stale_referral_cache_record(stale_referral_f516_publication, require_current=False)
    stale_referral_f516_recovery_path = s05 / 'resolver-stale-referral-recovery-f516029.json'
    verify_group(ROOT, [stale_referral_f516_recovery_path],
                 'd05fbb13ac12b98008c7d3163c037c7dce9733a61df7c11326b9c38eb41d78cb',
                 'S05 current stale-referral deadline recovery at f516029')
    stale_referral_f516_stock = json.loads(
        (s05 / 'resolver-stale-referral-daemon-current-f516029-a.json').read_bytes())
    verify_recovery(json.loads(stale_referral_f516_recovery_path.read_bytes()),
                    stale_referral_f516_publication,
                    stale_referral_f516_stock['provenance']['daemon_executable_sha256'])
    print('S05 f516029 stale-referral replay is verified as historical; cache retry publication and both deadline-order recovery states verified.')

    requalification_required = False
    for revision, publication_digest, recovery_digest, expected_current in (
            ('380dab5', '26aef942f143718bf568f541d72443523584f12af893fde20b5f803689442e06',
             '22f932dc49ee0653706eba0644f9440eb9465b2c8577240ebf74503cab7129b7', False),
            (ARCHIVED_STALE_REFERRAL_REPLAY[:7], 'b78de997530d4b3582532538afc98b2ab0d462bb17b3d492be2bec09677861d7',
             'f6fe8818634a37f81f644c24647e7ca4783558060ca43ea06cf64db5802c23eb', False),
            ('29400f9', '56c9408265b9a3974e1bfef9025c5a121bd0635c55cdc2bc66ec7947faf0179e',
             'f93afed30d04ecd7f393efb2c8ae2e97094494a6153a3efc57a467b8004da179', False),
            ('5bec46c', 'ccb3c4142098c873962957510d7f5200f1bda5233e9a13f9ff8ca41e306b6bc1',
             '587c7972b1da13f67272dcf441046f189a492e77212502ff5f829f71a5a96643', False),
            ('ea72324', '948aa2edd6b8e085188ea6001897d8b1e3933c1be513c7c96eee5198271ab86f',
             'e0a3064d379eb389a47055a6e9a0603aaa6e58e3d1dd401b929010ae1ebaf211', False),
            ('a5b48f8', '4c6d78252fbc86dc50cae144409ccb23d3963b5c0685ffc70470adeb32cafffe',
             'a31d938dd2a43441f8a5c48204757ba12df875e87cacaa09704ad03b2f75b2eb', False),
            ('6d93eff', 'fe305fb14de921bfdf1b88247241c93aad6c81aa69afbc3c543b2f689ce27f39',
             'cf66a6962fb3bea2fc2575ace1c68270e900847a7d473c07c46387537bd5003d', False),
            ('295f8ad', 'e8f87e56731e081b4b9354ff2f200a254196e46c8fd6565af59e1525c96b62e6',
             '944d19d240991810f00a601456e8f0d694326d2dcb3cb6ebc84e9d8b7fbf81c9', False),
            ('a3d859a', 'd62820f1226fa2ee214c72e8028e0cffce561914dd9487302714429786c24e63',
             'd9df788e75a597268d747785a32676820d11b8ad7de17238ffdfe42737f5bd44', False),
            ('f81a7e3', '314a23c86994e27d3e08b12c5c407b9cc1b30e263149b22969586496a3d2e2f1',
             '7dae482164eb4fcafe619c62a057b5fa574832b220fc1d274ae13aedd0f344b5', False),
            ('b270ae2', '9fcfed0e9388f5084290c9244289fc755ba1beb97a52181ad9e9a774d27c4200',
             'a445d82374c5ac6a78167f24358616360d3f8f592a19ff301f50c886cbdc193d', False),
            ('8c282fe', '7f684211ca23b1b2d332df264c055eac0ba1c55f3b7d25a5f5bdd62c5f986b96',
             '4bc4a79980cb0a020b90f87556c6646efaad7a3c2bce5a6f935158ba49b299bc', False),
            ('1296462', '862b5773c00027e295c30f364d2c41b8acfe64331c5a7d3896e8aad712ae9eeb',
             'd34ca13e089a4ebdc595762a16855c2b65cd90280bb91a1d2428602ef0f3a207', False),
            ('13a8b0b', 'fabba3e324ec986a774bdcfc7360cb532a5fd9e6af9ec8e5e9ea2fe3cb53f430',
             'f32489c771a7e30ed255d54eac3b8ed7931d5593bb8bf57a61741bc25cf8b5a2', False),
            ('c1940c7', '646f4d7fa0b9a7b4fa9a98af4dc80896683811bfbf233b40fe5870bf90583119',
             '77733bd7f9d4801077eb93c1f9fb1844e5042f46fb7c9166a9f27cb4edb60c0a', False),
            ('a60e9b9', '071564a55e9f860ee19c9220bbd32bbcac84047ee685b4f5c1e54880ec170a4b',
             '955cd312ebc9acd8a502c3aaf85fcd34429109d5145396e250ac93863013b39e', False),
            ('5cc9549', 'c74d9caf53c0b5e5e28dc72e3e4990485b0aa67b5a4ad2d0063498772f343808',
             'd1c235566c3fd156164df120695ca78d17a0b0dd56632e01614a7fcf4e3af684', False),
            ('83c70a1', 'a5d2719ac6b8d4706fbb0aadf519fcf840ee9f73f23a1b94d9f66f371b2b151e',
             '33cb38c0575bc886cef8c01680d014f8b9de1fab6e74064d8df4da8e0b40de90', False),
            ('87a0849', 'df1276a61760272e9f921007a85f8a69199c59b8a52415f6cf8d814fce200635',
             'd50091e550fe811a101ec0276137ac9a323c6789384edf63ccb36b98622cbe99', False),
            ('3809839', '3b8f574934229cf22e04308e8659c71f741a28f1be8f0b073c5d92dec680eb41',
             'e7bb7944fcc96d3ffeaa410a89fd944d53feec93cc27946b6e4da07568d41b1c', False),
            ('a821a03', '7c9f0e318de65cc1332ed197854fe7cc86bf3519cb139d0cd47be15ca5bcb8e6',
             'b40721cdcfa6642c209aae7a481fb605f8932fa929f0f3fa1235811df2f5d8dc', False),
            ('970b421', 'c56c3b12f606b974d9d9cb74081cdc1c2337a772461336bec5bd1ff0560e0e86',
             '9ce4f90c3ab997fa7e4fa3af491842bc415e6846525b45415e8cd09a42b46b2b', False),
            ('5c64fee', '6c9a71d9a77fc72f56fc361eef1e6edae891f2d04534a4a11fe5e0fd5c64444a',
             '35a32ff8c48ff28f81d0e70462262649c6d6d8a701bc805021e31adf36afb750', False),
            ('561c75f', 'f3011f4a75365cd039f6ae68ec39b687f09790c878368c084cab4d8b08d78c02',
             '74375375e23a7cf9455104add6eb0562fe923afdedcb5753fa8138de474dd685', False),
            ('b573029', 'd446891af744fa2d4fc4d2cc664feccb844bb95e5be199fb2cfa516b526fa26f',
             '7b77e5ce7a319f600399097acfda2526df2a6ec99471cf380cfcb9e17b56a33c', False),
            ('9aa0d62', '58b523fba0cc9e92a64d29cf5137a282ee518511fd8c6900327cd74d1a35835e',
             'd0721032b91ae1105c770c9ccd83652544c490b02c0a4a18246fcd90c9c602c1', False),
            ('3972c64', '9aae10fe98e6bcb715b27cef0ddbd8d5b1edbd3f1dde7c265db3895751afa53c',
             '169b26df766d48a24ec064622b0dd301e4b86a85f859c2e9626d0d5297d67b45', False),
            ('36bf831', '95fb764fc0af67de033158f1ee14adce55405f3f516dc1355ba450492dfd5de3',
             '7048606b3aead18dfd0719a87f7e961ad85c77b9dcca3de09770bf0fce1c8b15', False),
            ('a668dfb', 'b74949402f85d3401966c6d0c9df8f9908937867830ea0054ffa3d973f50d671',
             '274299be5c321a2dde4656833faf607a473a00019f6f169f211958fab30cb099', True)):
        stock_paths = [s05 / f'resolver-stale-referral-daemon-current-{revision}-{run}.json'
                       for run in ('a', 'b')]
        source_commit = json.loads(stock_paths[0].read_bytes())['provenance']['source_commit']
        current = expected_current and same_runtime_source(ROOT, source_commit, 'HEAD')
        requalification_required |= expected_current and not current
        compare_native_stale_referral(*stock_paths, require_current=current)
        publication_path = s05 / f'resolver-stale-referral-cache-{revision}.json'
        verify_group(ROOT, [publication_path], publication_digest,
                     f'S05 stale-referral cache publication at {revision}')
        publication = json.loads(publication_path.read_bytes())
        verify_stale_referral_cache_record(publication, require_current=current)
        recovery_path = s05 / f'resolver-stale-referral-recovery-{revision}.json'
        verify_group(ROOT, [recovery_path], recovery_digest, f'S05 stale-referral deadline recovery at {revision}')
        stock = json.loads(stock_paths[0].read_bytes())
        verify_recovery(json.loads(recovery_path.read_bytes()), publication,
                        stock['provenance']['daemon_executable_sha256'])
        status = 'source-current' if current else 'historical'
        print(f'S05 {revision} {status} stale-referral replay verified cache retry publication and both deadline orders.')
        if publication['schema'] == 2:
            print(f'S05 {revision} stale-referral reads retained the published generation, active retry and zero flights in two daemons.')
    return requalification_required
