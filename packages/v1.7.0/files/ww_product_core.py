# -*- coding: utf-8 -*-
"""雯助手正规化核心模块（纯标准库，磁盘层加载，不改 PYZ / 不重打 exe）。

功能：
1. 版本号统一读取程序目录 VERSION.txt，并注入 /api/state 响应（左下角版本自动跟随）；
2. 权限模式：admin（管理员，默认）/ operator（操作员）；
   - 操作员可正常使用改价、查单、看板等业务功能；
   - 操作员修改系统配置接口（POST /api/config 等）由后端硬拦截返回 403 + 中文原因；
   - 首次切为操作员需设 4~8 位数字管理 PIN，切回管理员需输入 PIN（防猜限频）；
3. 前端运行异常收集接口（POST /api/prod/error/report），自动脱敏落盘；
4. 诊断日志包导出接口（POST /api/prod/diagnostics/export），自动脱敏 Key/Token/密码/手机号；
5. 软件更新接口：GET /api/prod/update/status，POST /api/prod/update/check、POST /api/prod/update/apply。
"""
from __future__ import annotations

import datetime as _dt
import gc as _gc
import hashlib as _hashlib
import json as _json
import os as _os
import platform as _platform
import re as _re
import shutil as _shutil
import socket as _socket
import sys as _sys
import threading as _threading
import time as _time
import urllib.parse as _up
import zipfile as _zip
from pathlib import Path as _Path

ROLE_FILE_NAME = "role_guard.json"
ERROR_LOG_NAME = "diag_errors.jsonl"
APP_VERSION_FALLBACK = "1.7.0"

# 操作员模式下锁定的系统配置写入接口（注意：/api/update 是订单数据更新，必须放行！）
OPERATOR_LOCKED_POST = frozenset({
    "/api/config",
    "/api/autostart",
    "/api/cloud/config",
    "/api/ocr/config",
    "/api/ocr/policy",
})

_LOCK = _threading.RLock()
_ROLE_CACHE = {"mtime": -1, "role": "admin", "pin_set": False}
_PIN_FAIL = {"count": 0, "locked_until": 0.0}
_PIN_LOCK = _threading.Lock()


def data_dir() -> _Path:
    base = _os.environ.get("LOCALAPPDATA") or str(_Path.home())
    p = _Path(base) / "WenWenWorkbench"
    p.mkdir(parents=True, exist_ok=True)
    return p


def app_dir() -> _Path:
    """程序根目录：优先按 sys.executable 定位，兼容 frozen 安装目录与开发目录，不写死盘符。"""
    if getattr(_sys, "frozen", False):
        return _Path(_sys.executable).resolve().parent
    here = _Path(__file__).resolve()
    for cand in (here.parent.parent.parent, here.parent.parent):
        if (cand / "_internal").is_dir() or (cand / "雯助手.exe").is_file():
            return cand
    return here.parent


def role_file() -> _Path:
    return data_dir() / ROLE_FILE_NAME


def _sha256_hex(text: str) -> str:
    return _hashlib.sha256(str(text).encode("utf-8")).hexdigest()


def _read_role_file() -> dict:
    fp = role_file()
    try:
        if fp.is_file():
            j = _json.loads(fp.read_text(encoding="utf-8"))
            if isinstance(j, dict):
                role = "operator" if str(j.get("role")) == "operator" else "admin"
                ph = str(j.get("pin_sha256") or "")
                return {"role": role, "pin_set": bool(ph), "pin_hash": ph}
    except Exception:
        pass
    return {"role": "admin", "pin_set": False, "pin_hash": ""}


def get_role_info() -> dict:
    fp = role_file()
    try:
        mt = fp.stat().st_mtime_ns if fp.exists() else 0
    except Exception:
        mt = 0
    with _LOCK:
        if _ROLE_CACHE["mtime"] != mt:
            raw = _read_role_file()
            _ROLE_CACHE.update({"mtime": mt, "role": raw["role"], "pin_set": raw["pin_set"]})
        return {"role": _ROLE_CACHE["role"], "pin_set": _ROLE_CACHE["pin_set"]}


def _write_role_file(role: str, pin_hash: str | None = None) -> None:
    existing = _read_role_file()
    fp = role_file()
    data = {
        "role": role,
        "pin_sha256": pin_hash if pin_hash is not None else (existing["pin_hash"] or None),
        "updated_at": _dt.datetime.now().isoformat(timespec="seconds"),
    }
    tmp = fp.with_suffix(".json.tmp")
    tmp.write_text(_json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(fp)


def valid_pin(pin) -> bool:
    return bool(_re.fullmatch(r"\d{4,8}", str(pin or "").strip()))


def switch_role(target: str, pin=None, new_pin=None) -> dict:
    target = str(target or "").strip()
    if target not in ("admin", "operator"):
        return {"ok": False, "error": "无效的模式参数"}
    with _PIN_LOCK:
        now = _time.time()
        if _PIN_FAIL["locked_until"] > now:
            wait_s = int(_PIN_FAIL["locked_until"] - now) + 1
            return {"ok": False, "error": f"管理 PIN 连续输错次数过多，请 {wait_s} 秒后再试"}

        cur = _read_role_file()
        if target == cur["role"]:
            return {"ok": True, "role": cur["role"], "pin_set": cur["pin_set"], "msg": "当前已是该模式"}

        if target == "operator":
            chosen = str(new_pin or pin or "").strip()
            if chosen:
                if not valid_pin(chosen):
                    return {"ok": False, "error": "管理 PIN 须为 4~8 位纯数字（用于以后切回管理员）"}
                _write_role_file("operator", _sha256_hex(chosen))
            elif cur["pin_set"]:
                _write_role_file("operator")
            else:
                return {
                    "ok": False, "need_pin": True,
                    "error": "首次开启操作员模式，请设置一个 4~8 位数字管理 PIN（以后切回管理员时需要输入）",
                }
            with _LOCK:
                _ROLE_CACHE["mtime"] = -1
            return {"ok": True, "role": "operator", "pin_set": True, "msg": "已切换为操作员模式，系统参数已锁定"}

        # 切回管理员：校验 PIN
        pin_str = str(pin or "").strip()
        if not pin_str or not valid_pin(pin_str):
            return {"ok": False, "need_pin": True, "error": "请输入管理 PIN 切回管理员模式"}
        if _sha256_hex(pin_str) != cur["pin_hash"]:
            _PIN_FAIL["count"] += 1
            if _PIN_FAIL["count"] >= 5:
                _PIN_FAIL["locked_until"] = _time.time() + 30
                _PIN_FAIL["count"] = 0
            return {"ok": False, "need_pin": True, "error": "管理 PIN 不正确，请重新输入"}
        _PIN_FAIL["count"] = 0
        _PIN_FAIL["locked_until"] = 0.0
        _write_role_file("admin")
        with _LOCK:
            _ROLE_CACHE["mtime"] = -1
        return {"ok": True, "role": "admin", "pin_set": cur["pin_set"], "msg": "已切回管理员模式，全部设置已解锁"}


def get_version() -> str:
    for c in (app_dir() / "VERSION.txt", app_dir() / "version.txt"):
        try:
            if c.is_file():
                t = c.read_text(encoding="utf-8").strip().lstrip("vV").strip()
                if _re.fullmatch(r"\d+\.\d+\.\d+(?:[-\w.]+)?", t):
                    return t
        except Exception:
            pass
    return APP_VERSION_FALLBACK


# ---- 日志与报错脱敏 ----
_SKEY = _re.compile(r"sk-[A-Za-z0-9_\-]{8,}")
_KV_SECRET = _re.compile(
    r'((?:api_?key|access_?token|refresh_?token|token|password|secret|authorization|cookie)["\']?\s*[:=]\s*["\']?)([^"\'\r\n,}\s]{3,})',
    _re.I,
)
_PHONE = _re.compile(r"(?<!\d)(1[3-9]\d)\d{4}(\d{4})(?!\d)")


def scrub_text(text: str) -> str:
    if not text:
        return ""
    s = _SKEY.sub("sk-****", str(text))
    s = _KV_SECRET.sub(lambda m: m.group(1) + "***", s)
    s = _PHONE.sub(r"\1****\2", s)
    return s


def consume_body(handler) -> None:
    """读取并丢弃 POST body（仅用于我们直接回响应、不再转交下游 handler 的路径）。"""
    try:
        cl = int(handler.headers.get("Content-Length") or 0)
    except Exception:
        cl = 0
    if 0 < cl <= 2 * 1024 * 1024:
        try:
            handler.rfile.read(min(cl, 2 * 1024 * 1024))
        except Exception:
            pass


def read_json_body(handler) -> dict:
    try:
        cl = int(handler.headers.get("Content-Length") or 0)
    except Exception:
        cl = 0
    if cl <= 0 or cl > 2 * 1024 * 1024:
        return {}
    raw = handler.rfile.read(min(cl, 2 * 1024 * 1024))
    try:
        j = _json.loads(raw.decode("utf-8") or "{}")
        return j if isinstance(j, dict) else {}
    except Exception:
        return {}


def record_client_error(info: dict) -> None:
    try:
        clean = {
            "time": _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "page": scrub_text(str((info or {}).get("page") or ""))[:120],
            "kind": scrub_text(str((info or {}).get("kind") or ""))[:60],
            "message": scrub_text(str((info or {}).get("message") or ""))[:600],
            "stack": scrub_text(str((info or {}).get("stack") or ""))[:1500],
        }
        if not clean["message"] and not clean["stack"]:
            return
        fp = data_dir() / ERROR_LOG_NAME
        with _LOCK:
            if fp.exists() and fp.stat().st_size > 512 * 1024:
                raw = fp.read_bytes()[-262144:]
                tmp = fp.with_suffix(".tmp")
                tmp.write_bytes(b"".join(raw.splitlines(keepends=True)[-400:]))
                tmp.replace(fp)
            with fp.open("a", encoding="utf-8") as f:
                f.write(_json.dumps(clean, ensure_ascii=False) + "\n")
    except Exception:
        pass


def _read_tail(p: _Path, max_lines: int = 300, max_bytes: int = 512 * 1024) -> str:
    try:
        if not p.is_file():
            return ""
        size = p.stat().st_size
        with open(p, "rb") as f:
            if size > max_bytes:
                f.seek(size - min(max_bytes, 512 * 1024))
            raw = f.read()
        return "\n".join(raw.decode("utf-8", "replace").splitlines()[-max_lines:])
    except Exception as e:
        return f"[读取日志失败: {type(e).__name__}]"


def _export_dir() -> _Path:
    try:
        exp_mod = _sys.modules.get("exports")
        if exp_mod is not None and hasattr(exp_mod, "export_dir"):
            return _Path(exp_mod.export_dir())
    except Exception:
        pass
    return data_dir() / "diagnostics"


def export_diagnostics(open_folder: bool = True) -> dict:
    try:
        ts = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"雯助手诊断日志_{ts}.zip"
        out_dir = _export_dir()
        out_dir.mkdir(parents=True, exist_ok=True)
        out_zip = out_dir / filename

        dd = data_dir()
        log_files = ["workbench.log", "launcher.log", "dashboard.log", "ocr-service.log", "service.log", "crash.log"]
        with _zip.ZipFile(out_zip, "w", _zip.ZIP_DEFLATED) as zf:
            for name in log_files:
                p = dd / name
                if p.is_file():
                    content = scrub_text(_read_tail(p, 300))
                    if content.strip():
                        zf.writestr(f"logs/{name}.tail.txt", content)
            err_fp = dd / ERROR_LOG_NAME
            if err_fp.is_file():
                zf.writestr("logs/frontend_errors.txt", scrub_text(_read_tail(err_fp, 80, 256 * 1024)))

            free_gb = None
            try:
                free_gb = round(_shutil.disk_usage(str(dd.anchor)).free / (1024 ** 3), 2)
            except Exception:
                pass
            ports_info = {}
            for pn in (8790, 8511, 8765):
                sock = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
                sock.settimeout(0.3)
                try:
                    is_listen = int(sock.connect_ex(("127.0.0.1", pn))) == 0
                except Exception:
                    is_listen = False
                finally:
                    sock.close()
                ports_info[str(pn)] = "监听中" if is_listen else "未监听"
            ri = get_role_info()
            env_txt = "\n".join([
                f"导出时间：{_dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                f"软件版本：{get_version()}",
                f"运行模式：{'管理员模式' if ri['role'] == 'admin' else '操作员模式'}",
                f"系统版本：{_platform.platform()}",
                f"Python 版本：{_platform.python_version()}",
                f"程序目录：{app_dir()}",
                f"配置与日志目录：{dd}（独立于程序目录，升级不覆盖）",
                f"剩余磁盘空间：{free_gb} GB",
                f"本地端口状态：{ports_info}",
            ])
            zf.writestr("环境信息.txt", env_txt)

        if open_folder:
            try:
                _os.startfile(str(out_dir))  # noqa: S606
            except Exception:
                pass
        return {"ok": True, "file": filename, "filename": filename, "path": str(out_zip), "dir": str(out_dir)}
    except Exception as e:
        return {"ok": False, "error": f"生成诊断包失败：{type(e).__name__}: {e}"}


# ---- HTTP 接口 ----
def _send_json(handler, code: int, obj: dict) -> None:
    payload = _json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
    try:
        handler._send(int(code), payload, "application/json; charset=utf-8")
    except TypeError:
        handler._send(int(code), payload)


def _soft_update_module():
    import importlib.util as _iu
    p = _Path(__file__).resolve().parent / "ww_soft_update.py"
    if not p.is_file():
        return None
    spec = _iu.spec_from_file_location("ww_soft_update", str(p))
    mod = _sys.modules.get("ww_soft_update")
    if mod is None:
        mod = _iu.module_from_spec(spec)
        _sys.modules["ww_soft_update"] = mod
    spec.loader.exec_module(mod)
    return mod


def handle_prod_get(handler, path: str) -> bool:
    if path == "/api/prod/info":
        ri = get_role_info()
        _send_json(handler, 200, {
            "ok": True,
            "version": get_version(),
            "role": ri["role"],
            "pin_set": ri["pin_set"],
            "app_dir": str(app_dir()),
            "data_dir": str(data_dir()),
            "data_separated": True,
            "mode_label": "管理员模式" if ri["role"] == "admin" else "操作员模式",
        })
        return True
    if path == "/api/prod/update/status":
        m = _soft_update_module()
        st = m.get_state() if m else {"ok": False, "error": "更新模块不可用"}
        st["role"] = get_role_info()["role"]
        st["version"] = get_version()
        _send_json(handler, 200, st)
        return True
    return False


def handle_prod_post(handler, path: str) -> bool:
    if not path.startswith("/api/prod/"):
        return False
    if path == "/api/prod/error/report":
        body = read_json_body(handler)
        record_client_error(body)
        _send_json(handler, 200, {"ok": True})
        return True
    if path == "/api/prod/role":
        body = read_json_body(handler)
        target = str(body.get("target") or body.get("role") or "").strip()
        r = switch_role(target, pin=body.get("pin"), new_pin=body.get("new_pin"))
        _send_json(handler, 200 if r.get("ok") else 403, r)
        return True
    if path == "/api/prod/diagnostics/export":
        body = read_json_body(handler)
        res = export_diagnostics(bool(body.get("open_folder", True)))
        _send_json(handler, 200 if res.get("ok") else 500, res)
        return True
    if path == "/api/prod/update/check":
        consume_body(handler)
        m = _soft_update_module()
        res = m.check_update() if m else {"ok": False, "error": "更新模块加载失败"}
        _send_json(handler, 200, res)
        return True
    if path == "/api/prod/update/apply":
        ri = get_role_info()
        if ri["role"] != "admin":
            consume_body(handler)
            _send_json(handler, 403, {
                "ok": False, "code": "OPERATOR_LOCKED",
                "error": "当前为操作员模式，升级软件需先切回管理员模式。",
            })
            return True
        body = read_json_body(handler)
        if body.get("confirm") is not True:
            _send_json(handler, 400, {"ok": False, "error": "请确认升级后再执行（需传 confirm: true）"})
            return True
        m = _soft_update_module()
        res = m.apply_update(app_dir(), data_dir()) if m else {"ok": False, "error": "更新模块不可用"}
        code = 200 if res.get("ok") else (409 if res.get("busy") else 500)
        _send_json(handler, code, res)
        return True
    consume_body(handler)
    _send_json(handler, 404, {"ok": False, "error": "未找到该功能接口"})
    return True


def wrap_handler_class(handler_cls):
    if handler_cls is None or getattr(handler_cls, "_ww_prod_wrapped", False):
        return handler_cls

    orig_get = getattr(handler_cls, "do_GET", None)
    orig_post = getattr(handler_cls, "do_POST", None)
    orig_send = getattr(handler_cls, "_send", None)

    if callable(orig_send) and not getattr(orig_send, "_ww_prod_send_hooked", False):
        def _prod_send(self, code, body, *args, **kwargs):
            try:
                ctype = args[0] if args else kwargs.get("content_type", kwargs.get("ctype", ""))
                if isinstance(body, (bytes, bytearray)):
                    pth = _up.urlsplit(getattr(self, "path", "") or "").path
                    if pth == "/api/state" and (b"json" in str(ctype).encode() or body[:1] == b"{"):
                        j = _json.loads(bytes(body).decode("utf-8"))
                        if isinstance(j, dict):
                            j["version"] = get_version()
                            j["prod_role"] = get_role_info()["role"]
                            body = _json.dumps(j, ensure_ascii=False, default=str).encode("utf-8")
            except Exception:
                pass
            return orig_send(self, code, body, *args, **kwargs)
        _prod_send._ww_prod_send_hooked = True
        handler_cls._send = _prod_send

    if callable(orig_get):
        def _prod_get(self, *args, **kwargs):
            try:
                pth = _up.urlsplit(getattr(self, "path", "") or "").path
                if pth in ("/api/prod/info", "/api/prod/update/status") and handle_prod_get(self, pth):
                    return None
            except Exception as exc:
                try:
                    _send_json(self, 500, {"ok": False, "error": f"接口处理失败：{type(exc).__name__}"})
                    return None
                except Exception:
                    pass
            return orig_get(self, *args, **kwargs)
        handler_cls.do_GET = _prod_get

    if callable(orig_post):
        def _prod_post(self, *args, **kwargs):
            try:
                pth = _up.urlsplit(getattr(self, "path", "") or "").path
            except Exception:
                pth = ""
            if pth.startswith("/api/prod/"):
                try:
                    if handle_prod_post(self, pth):
                        return None
                except Exception as exc:
                    try:
                        _send_json(self, 500, {"ok": False, "error": f"操作未完成：{type(exc).__name__}"})
                    except Exception:
                        pass
                    return None
            if pth in OPERATOR_LOCKED_POST and get_role_info()["role"] == "operator":
                consume_body(self)
                _send_json(self, 403, {
                    "ok": False,
                    "code": "OPERATOR_LOCKED",
                    "error": "当前处于「操作员模式」，系统参数、密钥与后台设置已锁定，不可修改。\n如需调整，请前往「设置」输入管理 PIN 切回管理员模式。",
                })
                return None
            try:
                return orig_post(self, *args, **kwargs)
            except Exception as exc:
                try:
                    _send_json(self, 500, {"ok": False, "error": f"服务处理异常：{type(exc).__name__}"})
                except Exception:
                    pass
                return None
        handler_cls.do_POST = _prod_post

    handler_cls._ww_prod_wrapped = True
    return handler_cls


def install_on_class(handler_cls) -> bool:
    try:
        wrap_handler_class(handler_cls)
        return True
    except Exception:
        return False


def install() -> int:
    n = 0
    seen = set()
    for obj in list(_gc.get_objects()):
        try:
            if isinstance(obj, type) and obj.__name__ == "Handler" and id(obj) not in seen:
                if hasattr(obj, "_send") and (hasattr(obj, "do_POST") or hasattr(obj, "do_GET")):
                    seen.add(id(obj))
                    if install_on_class(obj):
                        n += 1
        except Exception:
            continue
    return n
