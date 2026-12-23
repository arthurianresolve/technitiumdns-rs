"""Share immutable reference assemblies while copying per-process configuration."""

import errno
import os
from pathlib import Path
import shutil


def copy_reference_file(source, destination):
    source = Path(source)
    if source.suffix in ('.dll', '.pdb') and not source.is_symlink():
        try:
            os.link(source, destination)
        except OSError as error:
            if error.errno != errno.EXDEV:
                raise
        else:
            return str(destination)
    return shutil.copy2(source, destination)
