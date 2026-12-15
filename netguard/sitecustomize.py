"""The network guard of the release's runner. The runner puts this folder on PYTHONPATH for every step it starts, so each
Python process loads it first: every socket connection attempt fails with an error, and is written to the file named by
STUDY_NET_LOG, so the run shows that no request was made. When STUDY_OPEN_LOG names a file, every file the process opens
is listed there at the process's end, one JSON line per process."""
import atexit, json, os, socket, sys


def _blocked(*a, **k):
    p = os.environ.get("STUDY_NET_LOG")
    if p:
        with open(p, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"pid": os.getpid(), "argv": [os.path.basename(x) for x in sys.argv[:2]],
                                 "target": repr(a[1:2])[:120]}) + "\n")
    raise OSError("the network is blocked in this run")


socket.socket.connect = lambda self, *a, **k: _blocked(self, *a)
socket.socket.connect_ex = lambda self, *a, **k: _blocked(self, *a)
socket.create_connection = lambda *a, **k: _blocked(None, *a)

_OPEN_LOG = os.environ.get("STUDY_OPEN_LOG")
if _OPEN_LOG:
    _opened = {}

    def _hook(event, args):
        if event == "open" and args and isinstance(args[0], (str, bytes, os.PathLike)):
            try:
                p = os.path.abspath(os.fsdecode(args[0]))
            except (TypeError, ValueError):
                return
            mode = args[1] if len(args) > 1 and isinstance(args[1], str) else "r"
            _opened[p] = _opened.get(p, "") + ("w" if any(c in mode for c in "wax+") else "r")

    def _write():
        try:
            with open(_OPEN_LOG, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"pid": os.getpid(), "argv": [os.path.basename(x) for x in sys.argv[:2]],
                                     "opened": {k: ("w" if "w" in v else "r") for k, v in sorted(_opened.items())}}) + "\n")
        except OSError:
            pass

    sys.addaudithook(_hook)
    atexit.register(_write)
