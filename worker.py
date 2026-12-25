# VACANCY DESK 2.0 worker bootstrap.
import os, tarfile, runpy
_root = os.path.dirname(__file__)
if not os.path.isfile(os.path.join(_root, "_vd2_worker_impl.py")):
    with tarfile.open(os.path.join(_root, "source.tar.gz"), "r:gz") as _tar:
        _tar.extractall(path=_root)
runpy.run_path(os.path.join(_root, "_vd2_worker_impl.py"), run_name="__main__")
