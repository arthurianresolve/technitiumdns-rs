"""Hash a source manifest at one Git revision with a single batch read."""

import hashlib
import io
import subprocess

from compare_policy_lists import require


def source_blobs(root, commit, paths):
    """Read raw blobs by size so binary content and trailing newlines are significant."""
    paths = tuple(paths)
    names = [f'{commit}:{path}'.encode() for path in paths]
    require(all(b'\n' not in name and b'\0' not in name for name in names),
            'invalid Git source request')
    data = subprocess.check_output(['git', 'cat-file', '--batch'], cwd=root,
                                   input=b''.join(name + b'\n' for name in names))
    stream = io.BytesIO(data)
    for path in paths:
        header = stream.readline().split()
        require(len(header) == 3 and header[1] == b'blob' and header[2].isdigit(),
                f'expected a committed source blob at {commit}:{path}')
        size = int(header[2])
        blob = stream.read(size)
        require(len(blob) == size and stream.read(1) == b'\n', f'incomplete source blob at {commit}:{path}')
        yield path, blob
    require(not stream.read(1), 'unexpected Git source response')


def source_digests(root, commit, paths):
    return {path: hashlib.sha256(blob).hexdigest()
            for path, blob in source_blobs(root, commit, paths)}
