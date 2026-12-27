"""Runtime Inspector and Cheat Engine-style memory scan/patch APIs.

Executes zero-dependency Python payloads through `pyhornet inject run --file`
so stripped/frozen runtimes missing `platform`, `json`, `inspect`, `os`,
`threading`, `gc`, or `ast` still work cleanly.
"""

from __future__ import annotations

import json
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterator, Mapping, Optional, Sequence

from .exceptions import PyHornetError, PyHornetParseError

if TYPE_CHECKING:
    from .client import PyHornet

JSON_SENTINEL = "__PYHORNET_JSON__"

_JSTR_HELPERS = r'''
def _jstr(s):
    out = ['"']
    for ch in str(s):
        c = ord(ch)
        if ch == '"': out.append('\\"')
        elif ch == '\\': out.append('\\\\')
        elif ch == '\b': out.append('\\b')
        elif ch == '\f': out.append('\\f')
        elif ch == '\n': out.append('\\n')
        elif ch == '\r': out.append('\\r')
        elif ch == '\t': out.append('\\t')
        elif c < 32 or c > 126: out.append('\\u%04x' % c)
        else: out.append(ch)
    out.append('"')
    return "".join(out)

def _jval(v):
    if v is None: return "null"
    if isinstance(v, bool): return "true" if v else "false"
    if isinstance(v, (int, float)): return str(v)
    if isinstance(v, str): return _jstr(v)
    if isinstance(v, (list, tuple)): return "[" + ",".join(_jval(x) for x in v) + "]"
    if isinstance(v, dict): return "{" + ",".join(_jstr(k) + ":" + _jval(val) for k, val in v.items()) + "}"
    return _jstr(str(v))
'''

RUNTIME_INSPECTOR_PAYLOAD = (
    r'''
import sys

try:
    import json as _json
except Exception:
    _json = None
try:
    import os as _os
except Exception:
    _os = None
try:
    import threading as _threading
except Exception:
    _threading = None
try:
    import inspect as _inspect
except Exception:
    _inspect = None
try:
    import gc as _gc
except Exception:
    _gc = None

_SENSITIVE = ("secret", "password", "passwd", "token", "api_key", "apikey", "private_key", "auth", "credential", "cookie")
def _is_sensitive(name):
    low = str(name).lower()
    for tok in _SENSITIVE:
        if tok in low:
            return True
    return False
'''
    + _JSTR_HELPERS
    + r'''
def _dumps(obj):
    if _json is not None:
        return _json.dumps(obj)
    return _jval(obj)

def _is_user_module(name, mod_file):
    if name == "__main__":
        return True
    if not mod_file:
        return False
    low = mod_file.replace("/", "\\").lower()
    if "\\lib\\" in low or "\\site-packages\\" in low or ("\\python3" in low and "\\dlls\\" in low):
        return False
    return True

def _is_class(obj):
    return isinstance(obj, type)

def _is_function(obj):
    return callable(obj) and hasattr(obj, "__code__") and not isinstance(obj, type)

def _safe_file_line(obj, fallback_file):
    co = getattr(obj, "__code__", None)
    if co is not None:
        return (getattr(co, "co_filename", None) or fallback_file), getattr(co, "co_firstlineno", None)
    if isinstance(obj, type):
        d = obj.__dict__
        m = d.get("__init__")
        mco = getattr(m, "__code__", None)
        if mco is not None:
            return (getattr(mco, "co_filename", None) or fallback_file), max(1, getattr(mco, "co_firstlineno", 1) - 1)
        for m in d.values():
            mco = getattr(m, "__code__", None)
            if mco is not None:
                return (getattr(mco, "co_filename", None) or fallback_file), max(1, getattr(mco, "co_firstlineno", 1) - 1)
    return fallback_file, None

def _fast_sig(name, fn):
    if _inspect is not None:
        try:
            return str(name) + str(_inspect.signature(fn))
        except Exception:
            pass
    co = getattr(fn, "__code__", None)
    if co is not None:
        argc = getattr(co, "co_argcount", 0)
        args = getattr(co, "co_varnames", ())[:argc]
        return str(name) + "(" + ", ".join(args) + ")"
    return str(name) + "(...)"

modules_out = []
classes_out = []
functions_out = []
globals_out = []
strings_out = []
_seen_str_owners = set()
_MAX_STRINGS = 1200

def _add_string(owner, location, source, key_name, val, editable=True):
    if len(strings_out) >= _MAX_STRINGS or not isinstance(val, str):
        return
    sk = str(key_name)
    redacted = _is_sensitive(sk)
    strings_out.append({
        "owner_id": str(id(owner)),
        "location": location,
        "source": source,
        "name": sk[:120],
        "value": "[REDACTED]" if redacted else val[:300],
        "length": 0 if redacted else len(val),
        "is_redacted": bool(redacted),
        "editable": bool(editable and not redacted),
    })

def _walk_value_strings(val, source, label, depth=0):
    if depth > 3 or len(strings_out) >= _MAX_STRINGS:
        return
    oid = id(val)
    if isinstance(val, dict):
        if oid in _seen_str_owners or len(val) > 300:
            return
        _seen_str_owners.add(oid)
        for k, v in list(val.items()):
            if isinstance(k, str) and k.startswith("__") and k.endswith("__"):
                continue
            if isinstance(v, str):
                _add_string(val, "dict", source + "." + label, k, v, True)
            elif isinstance(v, (dict, list, tuple)):
                _walk_value_strings(v, source, label + "[" + str(k) + "]", depth + 1)
    elif isinstance(val, list):
        if oid in _seen_str_owners or len(val) > 200:
            return
        _seen_str_owners.add(oid)
        for idx, v in enumerate(val):
            if isinstance(v, str):
                _add_string(val, "list", source + "." + label, str(idx), v, True)
            elif isinstance(v, (dict, list, tuple)):
                _walk_value_strings(v, source, label + "[" + str(idx) + "]", depth + 1)
    elif isinstance(val, tuple):
        if oid in _seen_str_owners or len(val) > 100:
            return
        _seen_str_owners.add(oid)
        for idx, v in enumerate(val):
            if isinstance(v, str):
                _add_string(val, "tuple", source + "." + label, str(idx), v, False)
            elif isinstance(v, (dict, list, tuple)):
                _walk_value_strings(v, source, label + "[" + str(idx) + "]", depth + 1)
    elif hasattr(val, "__dict__") and not _is_function(val) and not _is_class(val) and not hasattr(val, "__path__"):
        if oid in _seen_str_owners:
            return
        _seen_str_owners.add(oid)
        d = getattr(val, "__dict__", None)
        if isinstance(d, dict):
            cls_label = "instance:" + type(val).__name__ + "@" + hex(oid)
            for ak, av in list(d.items()):
                if isinstance(av, str):
                    _add_string(val, "instance", cls_label, ak, av, True)
                elif isinstance(av, (dict, list, tuple)):
                    _walk_value_strings(av, cls_label, str(ak), depth + 1)

all_names = list(sys.modules.keys())
all_names.sort()
if "__main__" in sys.modules:
    all_names = ["__main__"] + [n for n in all_names if n != "__main__"]

for name in all_names[:400]:
    mod = sys.modules.get(name)
    if mod is None:
        continue
    mod_file = getattr(mod, "__file__", None)
    is_builtin = mod_file is None
    is_pkg = hasattr(mod, "__path__")
    mod_dict = getattr(mod, "__dict__", None)
    attr_count = len(mod_dict) if isinstance(mod_dict, dict) else 0
    is_user = _is_user_module(name, mod_file)
    modules_out.append({
        "name": name,
        "file": str(mod_file) if mod_file else None,
        "is_builtin": bool(is_builtin),
        "is_package": bool(is_pkg),
        "attr_count": attr_count,
        "is_user": bool(is_user),
    })

    if not is_user or not isinstance(mod_dict, dict):
        continue

    for attr_name, val in list(mod_dict.items()):
        if attr_name.startswith("__") and attr_name.endswith("__"):
            continue
        if name == "__main__" and len(globals_out) < 250:
            redacted = _is_sensitive(attr_name)
            tname = type(val).__name__
            if redacted:
                preview = "[REDACTED]"
            else:
                try:
                    preview = repr(val)[:220]
                except Exception:
                    preview = "<unrepresentable>"
            expandable = (not redacted) and (
                isinstance(val, (dict, list, tuple, set))
                or (hasattr(val, "__dict__") and not _is_function(val) and not hasattr(val, "__path__"))
            )
            globals_out.append({
                "name": str(attr_name),
                "type_name": tname,
                "value_preview": preview,
                "is_expandable": bool(expandable),
                "is_redacted": bool(redacted),
                "source": "__main__",
            })

        if isinstance(val, str):
            _add_string(mod, "module", "module:" + str(name), attr_name, val, True)
        elif isinstance(val, (dict, list, tuple)):
            _walk_value_strings(val, "module:" + str(name), str(attr_name), 0)
        elif hasattr(val, "__dict__") and not _is_class(val) and not _is_function(val) and not hasattr(val, "__path__"):
            _walk_value_strings(val, "module:" + str(name), str(attr_name), 0)

        if _is_class(val) and getattr(val, "__module__", None) == name and len(classes_out) < 180:
            methods, class_methods, static_methods, attrs = [], [], [], []
            for mname, mobj in val.__dict__.items():
                if mname.startswith("__") and mname.endswith("__") and mname != "__init__":
                    continue
                if isinstance(mobj, staticmethod):
                    static_methods.append(mname)
                elif isinstance(mobj, classmethod):
                    class_methods.append(mname)
                elif _is_function(mobj):
                    methods.append(mname)
                else:
                    attrs.append(mname)
                    if isinstance(mobj, str):
                        _add_string(val, "class", "class:" + str(name) + "." + str(attr_name), mname, mobj, True)
                    elif isinstance(mobj, (dict, list, tuple)):
                        _walk_value_strings(mobj, "class:" + str(name) + "." + str(attr_name), str(mname), 0)
            cfile, cline = _safe_file_line(val, str(mod_file) if mod_file else None)
            classes_out.append({
                "name": attr_name,
                "module": name,
                "bases": [b.__name__ for b in getattr(val, "__bases__", ())],
                "file": cfile,
                "line": cline,
                "methods": methods[:60],
                "class_methods": class_methods[:40],
                "static_methods": static_methods[:40],
                "attributes": attrs[:60],
            })
        elif _is_function(val) and getattr(val, "__module__", None) == name and len(functions_out) < 250:
            ffile, fline = _safe_file_line(val, str(mod_file) if mod_file else None)
            ann = []
            raw_ann = getattr(val, "__annotations__", None)
            if isinstance(raw_ann, dict):
                for ak, av in list(raw_ann.items())[:20]:
                    ann.append(str(ak) + ": " + str(getattr(av, "__name__", av)))
            functions_out.append({
                "name": attr_name,
                "module": name,
                "file": ffile,
                "line": fline,
                "signature": _fast_sig(attr_name, val),
                "annotations": ann,
            })

if _gc is not None and len(strings_out) < _MAX_STRINGS:
    try:
        for _obj in _gc.get_objects():
            if len(strings_out) >= _MAX_STRINGS:
                break
            if id(_obj) in _seen_str_owners:
                continue
            _ot = type(_obj)
            if _ot in (dict, list, tuple, set, str, int, float, bool, type) or callable(_obj):
                continue
            _om = getattr(_ot, "__module__", "") or ""
            if not _om or _om in ("builtins", "sys", "os", "io", "re", "json", "logging", "typing", "importlib", "threading", "tkinter", "collections", "functools", "pathlib"):
                continue
            _od = getattr(_obj, "__dict__", None)
            if isinstance(_od, dict):
                _seen_str_owners.add(id(_obj))
                _inst_src = "instance:" + _ot.__name__ + "@" + hex(id(_obj))
                for _ak, _av in list(_od.items()):
                    if isinstance(_av, str):
                        _add_string(_obj, "instance", _inst_src, _ak, _av, True)
                    elif isinstance(_av, (dict, list, tuple)):
                        _walk_value_strings(_av, _inst_src, str(_ak), 1)
    except Exception:
        pass

modules_out.sort(key=lambda m: (0 if m["name"] == "__main__" else (1 if m["is_user"] else 2), m["name"].lower()))

try:
    py_ver = sys.version.split()[0]
except Exception:
    py_ver = "unknown"
try:
    cwd_val = _os.getcwd() if _os is not None else ""
except Exception:
    cwd_val = ""
try:
    thr_count = _threading.active_count() if _threading is not None else len(sys._current_frames())
except Exception:
    thr_count = 1

print("\n__PYHORNET_JSON__" + _dumps({
    "python_version": py_ver,
    "executable": str(getattr(sys, "executable", "")),
    "cwd": str(cwd_val),
    "active_threads": thr_count,
    "modules_total": len(all_names),
    "modules": modules_out,
    "classes": classes_out,
    "functions": functions_out,
    "globals": globals_out,
    "strings": strings_out,
}))
'''
)


def extract_json_line(stdout: str) -> str:
    """Extract the JSON payload emitted after `__PYHORNET_JSON__`, ignoring target stdout noise."""
    for line in reversed(stdout.splitlines()):
        idx = line.find(JSON_SENTINEL)
        if idx != -1:
            return line[idx + len(JSON_SENTINEL) :].strip()
    return stdout.strip()


def parse_inspector_payload(command: list[str], stdout: str, context: str) -> dict[str, Any]:
    """Extract and parse a sentinel-prefixed JSON object from remote execution stdout."""
    raw = extract_json_line(stdout)
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PyHornetParseError(command, raw[:120], exc) from exc
    if not isinstance(parsed, dict):
        raise PyHornetError(f"invalid {context} response: expected JSON object, got {type(parsed).__name__}")
    return parsed


@contextmanager
def temp_payload_file(code: str) -> Iterator[Path]:
    """Write a payload script to a temporary `.py` file and remove it afterward."""
    fd, raw_path = tempfile.mkstemp(prefix="pyhornet_payload_", suffix=".py")
    path = Path(raw_path)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(code)
        yield path
    finally:
        path.unlink(missing_ok=True)


def build_snapshot_payload() -> str:
    """Return the read-only Runtime Inspector snapshot payload."""
    return RUNTIME_INSPECTOR_PAYLOAD


def build_set_value_payload(source: str, name: str, value_literal: str) -> str:
    """Build a payload that updates a literal value in a module or class namespace."""
    return (
        "import sys\n"
        f"_src = {source!r}\n"
        f"_name = {name!r}\n"
        f"_raw = {value_literal!r}\n"
        "try:\n    import json as _json\nexcept Exception:\n    _json = None\n"
        "try:\n    import ast as _ast\nexcept Exception:\n    _ast = None\n"
        + _JSTR_HELPERS
        + r'''
def _parse_literal(text):
    if _ast is not None:
        return _ast.literal_eval(text)
    t = text.strip()
    if t == "None": return None
    if t == "True": return True
    if t == "False": return False
    if len(t) >= 2 and ((t[0] == '"' and t[-1] == '"') or (t[0] == "'" and t[-1] == "'")):
        return t[1:-1]
    try:
        return int(t)
    except ValueError:
        return float(t)

_val = _parse_literal(_raw)
if _src == "__main__":
    _mod = sys.modules.get("__main__")
    if _mod is None:
        raise RuntimeError("__main__ module not found")
    _mod.__dict__[_name] = _val
elif _src.startswith("module:"):
    _mname = _src[7:]
    _mod = sys.modules.get(_mname)
    if _mod is None:
        raise RuntimeError("module not loaded: " + _mname)
    _mod.__dict__[_name] = _val
elif _src.startswith("class:"):
    _full = _src[6:]
    if "." not in _full:
        raise RuntimeError("invalid class source: " + _src)
    _mname, _cname = _full.rsplit(".", 1)
    _mod = sys.modules.get(_mname)
    if _mod is None or _cname not in _mod.__dict__:
        raise RuntimeError("class not found: " + _full)
    setattr(_mod.__dict__[_cname], _name, _val)
else:
    raise RuntimeError("unsupported source: " + _src)

_out = {
    "name": _name,
    "source": _src,
    "type_name": "bool" if isinstance(_val, bool) else type(_val).__name__,
    "value_preview": repr(_val)[:220],
    "string_value": _val[:300] if isinstance(_val, str) else None,
}
print("\n__PYHORNET_JSON__" + (_json.dumps(_out) if _json is not None else _jval(_out)))
'''
    )


def build_memory_scan_payload(
    query: str = "",
    *,
    exact: bool = False,
    case_sensitive: bool = False,
    value_type: str = "any",
    narrow_to: Optional[Sequence[Mapping[str, Any]]] = None,
) -> str:
    """Build a Cheat Engine-style scanner payload over live Python objects."""
    normalized_narrow = (
        [{"owner_id": str(item["owner_id"]), "key": str(item["key"])} for item in narrow_to]
        if narrow_to is not None
        else None
    )
    return (
        "import sys\n"
        "try:\n    import gc as _gc\nexcept Exception:\n    _gc = None\n"
        "try:\n    import json as _json\nexcept Exception:\n    _json = None\n"
        f"_query = {query!r}\n"
        f"_exact = {bool(exact)!r}\n"
        f"_cs = {bool(case_sensitive)!r}\n"
        f"_vtype = {value_type!r}\n"
        f"_narrow = {normalized_narrow!r}\n"
        + _JSTR_HELPERS
        + r'''
_SENSITIVE = ("secret", "password", "passwd", "token", "api_key", "apikey", "private_key", "auth", "credential", "cookie")
def _is_sensitive(name):
    low = str(name).lower()
    for tok in _SENSITIVE:
        if tok in low:
            return True
    return False

_q_cmp = _query if _cs else _query.lower()

def _matches(val):
    if _vtype == "str":
        if not isinstance(val, str): return False
    elif _vtype == "int":
        if isinstance(val, bool) or not isinstance(val, int): return False
    elif _vtype == "float":
        if not isinstance(val, float): return False
    elif _vtype == "bool":
        if not isinstance(val, bool): return False
    else:
        if not isinstance(val, (str, int, float, bool)): return False
    if _query == "":
        return isinstance(val, str) and len(val) > 0 if _vtype in ("str", "any") else True
    s = val if isinstance(val, str) else str(val)
    if not _cs:
        s = s.lower()
    return (s == _q_cmp) if _exact else (_q_cmp in s)

_narrow_set = None
if _narrow is not None:
    _narrow_set = set((item["owner_id"], str(item["key"])) for item in _narrow)

_matches_out = []
_scanned = 0
_truncated = False
_MAX = 800
_seen_containers = set()

def _emit(owner_id, owner_type, owner_name, location, key, val, editable):
    global _truncated
    if len(_matches_out) >= _MAX:
        _truncated = True
        return
    sk = str(key)
    if _narrow_set is not None and (owner_id, sk) not in _narrow_set:
        return
    if _is_sensitive(sk):
        return
    if not _matches(val):
        return
    tname = "bool" if isinstance(val, bool) else type(val).__name__
    _matches_out.append({
        "owner_id": owner_id,
        "owner_type": owner_type,
        "owner_name": owner_name[:80],
        "location": location,
        "key": sk[:120],
        "value_type": tname,
        "value": (val[:300] if isinstance(val, str) else repr(val)[:220]),
        "is_redacted": False,
        "editable": bool(editable),
    })

_mod_names = list(sys.modules.keys())
if "__main__" in sys.modules:
    _mod_names = ["__main__"] + [n for n in _mod_names if n != "__main__"]

_obj_pool = []
for mname in _mod_names:
    mod = sys.modules.get(mname)
    if mod is None:
        continue
    mf = getattr(mod, "__file__", None)
    if mname != "__main__":
        if not mf:
            continue
        low = mf.replace("/", "\\").lower()
        if "\\lib\\" in low or "\\site-packages\\" in low:
            continue
    md = getattr(mod, "__dict__", None)
    if isinstance(md, dict):
        oid = str(id(mod))
        _seen_containers.add(id(mod))
        _seen_containers.add(id(md))
        _scanned += 1
        for k, v in list(md.items()):
            if isinstance(k, str) and k.startswith("__") and k.endswith("__"):
                continue
            if isinstance(v, (str, int, float, bool)):
                _emit(oid, "module", mname, "module", k, v, True)
            elif isinstance(v, type) and getattr(v, "__module__", None) == mname:
                _obj_pool.append(("class", mname + "." + getattr(v, "__name__", "?"), v))
            elif isinstance(v, (dict, list, tuple)):
                _obj_pool.append(("container", mname + "." + str(k), v))
            elif hasattr(v, "__dict__") and not callable(v) and type(v) is not type(sys):
                _obj_pool.append(("instance", mname + "." + str(k) + " (" + type(v).__name__ + ")", v))

if _gc is not None:
    try:
        for obj in _gc.get_objects():
            if len(_matches_out) >= _MAX:
                _truncated = True
                break
            _scanned += 1
            t = type(obj)
            if t is dict:
                if id(obj) in _seen_containers or len(obj) > 500:
                    continue
                _seen_containers.add(id(obj))
                oid = str(id(obj))
                if "__name__" in obj and "__file__" in obj:
                    mf = obj.get("__file__")
                    if isinstance(mf, str) and ("\\lib\\" in mf.lower() or "\\site-packages\\" in mf.lower()):
                        continue
                for k, v in list(obj.items()):
                    if isinstance(k, str) and k.startswith("__") and k.endswith("__"):
                        continue
                    if isinstance(v, (str, int, float, bool)):
                        _emit(oid, "dict", "dict@" + hex(id(obj)), "dict", k, v, True)
            elif t is list:
                if id(obj) in _seen_containers or len(obj) > 500:
                    continue
                _seen_containers.add(id(obj))
                oid = str(id(obj))
                for idx, v in enumerate(obj):
                    if isinstance(v, (str, int, float, bool)):
                        _emit(oid, "list", "list@" + hex(id(obj)), "list", idx, v, True)
            elif t is tuple:
                if id(obj) in _seen_containers or len(obj) > 200:
                    continue
                _seen_containers.add(id(obj))
                oid = str(id(obj))
                for idx, v in enumerate(obj):
                    if isinstance(v, (str, int, float, bool)):
                        _emit(oid, "tuple", "tuple@" + hex(id(obj)), "tuple", idx, v, False)
            elif isinstance(obj, type):
                mod_name = getattr(obj, "__module__", "") or ""
                if mod_name in ("builtins", "typing", "abc", "collections"):
                    continue
                if id(obj) in _seen_containers:
                    continue
                _seen_containers.add(id(obj))
                oid = str(id(obj))
                cname = mod_name + "." + getattr(obj, "__name__", "?")
                for k, v in list(obj.__dict__.items()):
                    if k.startswith("__") and k.endswith("__"):
                        continue
                    if isinstance(v, (str, int, float, bool)):
                        _emit(oid, "class", cname, "class", k, v, True)
            elif hasattr(obj, "__dict__") and not callable(obj):
                mod_name = getattr(t, "__module__", "") or ""
                if mod_name in ("builtins", "sys", "os", "io", "re", "json", "logging", "typing", "importlib"):
                    continue
                if id(obj) in _seen_containers:
                    continue
                _seen_containers.add(id(obj))
                oid = str(id(obj))
                iname = t.__name__ + "@" + hex(id(obj))
                d = getattr(obj, "__dict__", None)
                if isinstance(d, dict):
                    _seen_containers.add(id(d))
                    for k, v in list(d.items()):
                        if isinstance(v, (str, int, float, bool)):
                            _emit(oid, "instance", iname, "instance", k, v, True)
    except Exception:
        pass
else:
    for kind, label, obj in _obj_pool:
        if len(_matches_out) >= _MAX:
            _truncated = True
            break
        if id(obj) in _seen_containers:
            continue
        _seen_containers.add(id(obj))
        oid = str(id(obj))
        if kind == "class":
            for k, v in list(obj.__dict__.items()):
                if not (k.startswith("__") and k.endswith("__")) and isinstance(v, (str, int, float, bool)):
                    _emit(oid, "class", label, "class", k, v, True)
        elif kind == "instance":
            d = getattr(obj, "__dict__", None)
            if isinstance(d, dict) and id(d) not in _seen_containers:
                _seen_containers.add(id(d))
                for k, v in list(d.items()):
                    if isinstance(v, (str, int, float, bool)):
                        _emit(oid, "instance", label, "instance", k, v, True)
        elif isinstance(obj, dict):
            for k, v in list(obj.items()):
                if isinstance(v, (str, int, float, bool)):
                    _emit(oid, "dict", label, "dict", k, v, True)
        elif isinstance(obj, list):
            for idx, v in enumerate(obj):
                if isinstance(v, (str, int, float, bool)):
                    _emit(oid, "list", label, "list", idx, v, True)
        elif isinstance(obj, tuple):
            for idx, v in enumerate(obj):
                if isinstance(v, (str, int, float, bool)):
                    _emit(oid, "tuple", label, "tuple", idx, v, False)

_res = {"matches": _matches_out, "scanned_objects": _scanned, "truncated": _truncated}
print("\n__PYHORNET_JSON__" + (_json.dumps(_res) if _json is not None else _jval(_res)))
'''
    )


def build_memory_patch_payload(
    owner_id: str,
    location: str,
    key: str,
    value_type: str,
    new_value: str,
) -> str:
    """Build a payload that patches a specific live Python object reference."""
    return (
        "import sys\n"
        "try:\n    import gc as _gc\nexcept Exception:\n    _gc = None\n"
        "try:\n    import json as _json\nexcept Exception:\n    _json = None\n"
        f"_target_id = int({str(owner_id)!r})\n"
        f"_loc = {location!r}\n"
        f"_key = {str(key)!r}\n"
        f"_vtype = {value_type!r}\n"
        f"_raw = {str(new_value)!r}\n"
        + _JSTR_HELPERS
        + r'''
def _parse():
    if _vtype == "str":
        return _raw
    if _vtype == "int":
        return int(_raw.strip())
    if _vtype == "float":
        return float(_raw.strip())
    if _vtype == "bool":
        low = _raw.strip().lower()
        if low in ("true", "1", "yes"): return True
        if low in ("false", "0", "no"): return False
        raise ValueError("expected true/false for bool")
    return _raw

_new_val = _parse()

def _find_owner():
    _seen = set()
    def _walk(obj, depth):
        if depth > 4:
            return None
        oid = id(obj)
        if oid == _target_id:
            return obj
        if oid in _seen:
            return None
        _seen.add(oid)
        if isinstance(obj, dict):
            if len(obj) > 500:
                return None
            for v in list(obj.values()):
                found = _walk(v, depth + 1)
                if found is not None:
                    return found
        elif isinstance(obj, (list, tuple)):
            if len(obj) > 500:
                return None
            for v in obj:
                found = _walk(v, depth + 1)
                if found is not None:
                    return found
        elif isinstance(obj, type):
            for v in list(obj.__dict__.values()):
                if isinstance(v, (dict, list, tuple)):
                    found = _walk(v, depth + 1)
                    if found is not None:
                        return found
        elif hasattr(obj, "__dict__") and not callable(obj) and type(obj) is not type(sys):
            d = getattr(obj, "__dict__", None)
            if isinstance(d, dict):
                return _walk(d, depth + 1)
        return None

    for mname in list(sys.modules.keys()):
        m = sys.modules.get(mname)
        if m is None:
            continue
        if id(m) == _target_id:
            return m
        mf = getattr(m, "__file__", None)
        if mname != "__main__":
            if not mf:
                continue
            low = mf.replace("/", "\\").lower()
            if "\\lib\\" in low or "\\site-packages\\" in low:
                continue
        md = getattr(m, "__dict__", None)
        if isinstance(md, dict):
            found = _walk(md, 0)
            if found is not None:
                return found
    if _gc is not None:
        for obj in _gc.get_objects():
            if id(obj) == _target_id:
                return obj
    return None

_owner = _find_owner()
if _owner is None:
    raise RuntimeError("target object no longer exists in memory (id=" + str(_target_id) + ")")

if _loc == "dict":
    if _key in _owner:
        _owner[_key] = _new_val
    else:
        matched = False
        for k in list(_owner.keys()):
            if str(k) == _key:
                _owner[k] = _new_val
                matched = True
                break
        if not matched:
            _owner[_key] = _new_val
elif _loc == "list":
    _owner[int(_key)] = _new_val
elif _loc in ("module", "class", "instance"):
    setattr(_owner, _key, _new_val)
else:
    raise RuntimeError("location is not writable: " + _loc)

_res = {
    "owner_id": str(_target_id),
    "location": _loc,
    "key": str(_key),
    "value_type": "bool" if isinstance(_new_val, bool) else type(_new_val).__name__,
    "new_value": _new_val[:300] if isinstance(_new_val, str) else repr(_new_val)[:220],
}
print("\n__PYHORNET_JSON__" + (_json.dumps(_res) if _json is not None else _jval(_res)))
'''
    )


def _check_exec_result(exec_res: dict[str, Any], default_error: str) -> None:
    if not exec_res.get("ok", True):
        msg = exec_res.get("exception_message") or exec_res.get("traceback") or default_error
        raise PyHornetError(str(msg))


class InspectorClient:
    """High-level Runtime Inspector and Memory Scan/Patch client."""

    def __init__(self, client: PyHornet) -> None:
        self._client = client

    def snapshot(self, pid: int, *, timeout_ms: int = 15000) -> dict[str, Any]:
        """Capture modules (`__main__` pinned), classes, functions, globals, and strings from `pid`."""
        with temp_payload_file(build_snapshot_payload()) as path:
            exec_res = self._client.inject.run(pid, file=path, timeout_ms=timeout_ms)
        _check_exec_result(exec_res, "runtime introspection failed")
        parsed = parse_inspector_payload(
            [str(self._client.binary), "inject", "run", "--pid", str(pid)],
            exec_res.get("stdout", ""),
            "runtime inspector",
        )
        parsed["pid"] = pid
        parsed["duration_ms"] = exec_res.get("duration_ms", 0.0)
        parsed["captured_at"] = exec_res.get("timestamp", "")
        return parsed

    def set_value(
        self,
        pid: int,
        source: str,
        name: str,
        value_literal: str,
        *,
        timeout_ms: int = 10000,
        yes: bool = True,
    ) -> dict[str, Any]:
        """Safely update a literal value (`source` is `'__main__'`, `'module:...'`, or `'class:...'`)."""
        code = build_set_value_payload(source, name, value_literal)
        with temp_payload_file(code) as path:
            exec_res = self._client.inject.run(pid, file=path, timeout_ms=timeout_ms, yes=yes)
        _check_exec_result(exec_res, "failed to update runtime value")
        return parse_inspector_payload(
            [str(self._client.binary), "inject", "run", "--pid", str(pid)],
            exec_res.get("stdout", ""),
            "set-value",
        )

    def memory_scan(
        self,
        pid: int,
        query: str = "",
        *,
        exact: bool = False,
        case_sensitive: bool = False,
        value_type: str = "any",
        narrow_to: Optional[Sequence[Mapping[str, Any]]] = None,
        timeout_ms: int = 20000,
    ) -> dict[str, Any]:
        """Scan live Python objects for strings, ints, floats, or bools (supports narrowing via `narrow_to`)."""
        code = build_memory_scan_payload(
            query,
            exact=exact,
            case_sensitive=case_sensitive,
            value_type=value_type,
            narrow_to=narrow_to,
        )
        with temp_payload_file(code) as path:
            exec_res = self._client.inject.run(pid, file=path, timeout_ms=timeout_ms)
        _check_exec_result(exec_res, "memory scan failed")
        parsed = parse_inspector_payload(
            [str(self._client.binary), "inject", "run", "--pid", str(pid)],
            exec_res.get("stdout", ""),
            "memory scan",
        )
        parsed["duration_ms"] = exec_res.get("duration_ms", 0.0)
        return parsed

    def memory_patch(
        self,
        pid: int,
        owner_id: str,
        location: str,
        key: str,
        value_type: str,
        new_value: str,
        *,
        timeout_ms: int = 10000,
        yes: bool = True,
    ) -> dict[str, Any]:
        """Patch a live Python object reference returned by `memory_scan` or `snapshot`."""
        code = build_memory_patch_payload(owner_id, location, key, value_type, new_value)
        with temp_payload_file(code) as path:
            exec_res = self._client.inject.run(pid, file=path, timeout_ms=timeout_ms, yes=yes)
        _check_exec_result(exec_res, "memory patch failed")
        return parse_inspector_payload(
            [str(self._client.binary), "inject", "run", "--pid", str(pid)],
            exec_res.get("stdout", ""),
            "memory patch",
        )
