# VACANCY DESK 2.0 source bootstrap. The bundled implementation is extracted at runtime.
import os, tarfile
_bundle = os.path.join(os.path.dirname(__file__), "source.tar.gz")
with tarfile.open(_bundle, "r:gz") as _tar:
    _tar.extractall(path=os.path.dirname(__file__))
from _vd2_impl import *
