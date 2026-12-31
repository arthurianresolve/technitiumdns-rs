from copy import deepcopy
import unittest
from unittest.mock import patch

import native_admission_build
from native_admission_build import BUILD_ENV, CARGO_ARGS, FEATURES, validate_shape


def build_record():
    digest = 'a' * 64
    return dict(
        schema=1,
        role='admission',
        exit_code=0,
        features=FEATURES,
        profile='dev',
        cargo_args=CARGO_ARGS,
        environment=BUILD_ENV,
        isolated_target=True,
        rustc='rustc 1.99.1 (test)',
        binary_sha256=digest,
        build_log_sha256=digest,
        clean_log_sha256=digest,
        cargo_lock_sha256=digest,
        artifact_sha256=digest,
        source_root_sha256=digest,
        project_artifacts=[
            dict(manifest='crates/tdns-resolver/Cargo.toml', target='tdns_resolver', fresh=False),
            dict(manifest='crates/tdnsd/Cargo.toml', target='tdnsd', fresh=False),
        ],
    )


class AdmissionBuildTests(unittest.TestCase):
    def test_feature_enabled_clean_build_record_is_accepted(self):
        validate_shape(build_record())

    def test_wrong_feature_or_reused_daemon_artifact_is_rejected(self):
        for change, message in (
                (lambda record: record.update(features=['tdns-resolver/fixture-roots']),
                 'build configuration differs'),
                (lambda record: record['project_artifacts'][-1].update(fresh=True),
                 'repository rebuild evidence missing'),
                (lambda record: record['project_artifacts'].pop(),
                 'repository rebuild evidence missing')):
            record = deepcopy(build_record())
            change(record)
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                validate_shape(record)

    def test_runtime_drift_is_reported_before_new_schema_validation(self):
        record = {'source_commit': 'a' * 40}
        with patch.object(native_admission_build, 'validate_runtime_source',
                          side_effect=ValueError('runtime source differs from current committed source')):
            with self.assertRaisesRegex(ValueError, 'runtime source differs'):
                native_admission_build.validate(record)


if __name__ == '__main__':
    unittest.main()
