# -*- coding: utf-8 -*-
"""雯助手增量自更新模块（纯标准库）。

设计原则（安全底线）：
1. 只更新纯文本代码与前端资源（_internal/ 下的 .py/.html/.js/.css/.json 以及 VERSION.txt），
   绝不替换运行中的 exe/dll，绝不写入 data/、config.json、secrets.json、*.db、日志等任何用户数据与密钥；
2. 支持 jsDelivr / GitHub Raw 双源清单与双源包地址依次回退（适配国内网络）；
3. 下载后严格校验整包 SHA256 与包内 manifest.json 中每个文件的 SHA256、防 Zip Slip 路径穿越；
4. 更新前自动备份所有将被覆盖的旧文件到数据目录 updates/backups/<时间戳>/；
   由独立 PowerShell 脚本负责停主壳（绝不停 --service OCR 后台进程）、原子覆盖（失败自动回滚）并重新拉起主壳。
"""
from __future__ import annotations

import datetime as _dt
import hashlib as _hashlib
import json as _json
import os as _os
import re as _re
import shutil as _shutil
import subprocess as _sub
import sys as _sys
import tempfile as _temp
import threading as _threading
import time as _time
import urllib.request as _urlreq
import zipfile as _zip
from pathlib import Path as _Path

# 默认更新仓库（GitHub 公开仓库 ws6620020/wz-releases 的 main 分支）
REPO_OWNER = "ws6620020"
REPO_NAME = "wz-releases"
REPO_BRANCH = "main"

DEFAULT_MANIFEST_URLS = [
    f"https://cdn.jsdelivr.net/gh/{REPO_OWNER}/{REPO_NAME}@{REPO_BRANCH}/latest.json",
    f"https://raw.githubusercontent.com/{REPO_OWNER}/{REPO_NAME}/{REPO_BRANCH}/latest.json",
]

_ALLOWED_TOP_FILES = {"VERSION.txt"}
_ALLOWED_EXTS = {".py", ".html", ".js", ".css", ".json"}
_FORBIDDEN_NAMES = {
    "config.json", "secrets.json", "cloud.json", "role_guard.json", "local_token",
    "manifest.json", "update_channel.json",
}

_LOCK = _threading.Lock()
_STATE = {
    "phase": "idle",  # idle | checking | downloading | applying
    "last_check": None,
    "checked_at": "",
    "message": "",
    "error": None,
}


def _now_str() -> str:
    return _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def parse_version(v) -> tuple:
    s = str(v or "").strip().lstrip("vV")
    parts = s.split(".")
    nums = []
    for i in range(3):
        m = _re.match(r"^(\d+)", parts[i]) if i < len(parts) else None
        nums.append(int(m.group(1)) if m else 0)
    return tuple(nums)


def _friendly_net_err(e: Exception) -> str:
    msg = str(e) or type(e).__name__
    if "timed out" in msg.lower() or "timeout" in msg.lower() or "10060" in msg:
        return "连接更新服务器超时，请检查网络或稍后重试"
    if "11001" in msg or "11002" in msg or "getaddrinfo" in msg.lower() or "resolve" in msg.lower():
        return "无法连接更新服务器（DNS 解析失败），请检查本机网络后重试"
    if "404" in msg:
        return "云端尚未发布更新清单（HTTP 404）"
    if "10054" in msg or "connection reset" in msg.lower():
        return "更新服务器连接被重置，请稍后重试"
    return f"网络连接失败：{type(e).__name__}"


def _download_bytes(url: str, timeout: float = 12.0) -> bytes:
    """先用 urllib，失败回退 Windows 自带 curl.exe（国内 GitHub 访问更稳）。"""
    req = _urlreq.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) WenZhuShou-Updater/1.0",
        "Cache-Control": "no-cache",
    })
    try:
        with _urlreq.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except Exception as e1:
        tmp = _Path(_temp.gettempdir()) / f"ww_up_{int(_time.time() * 1000)}_{_os.getpid()}.bin"
        try:
            proc = _sub.run(
                ["curl.exe", "-L", "--connect-timeout", "8", "--max-time", str(int(timeout * 2)),
                 "-sS", "-o", str(tmp), url],
                capture_output=True, timeout=int(timeout * 2) + 5,
                creationflags=getattr(_sub, "CREATE_NO_WINDOW", 0),
            )
            if proc.returncode == 0 and tmp.is_file() and tmp.stat().st_size > 0:
                return tmp.read_bytes()
        except Exception:
            pass
        finally:
            try:
                if tmp.exists():
                    tmp.unlink()
            except Exception:
                pass
        raise e1


def _download_to_file(url: str, dest: _Path, timeout: float = 45.0) -> None:
    req = _urlreq.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) WenZhuShou-Updater/1.0",
    })
    try:
        with _urlreq.urlopen(req, timeout=timeout) as resp, open(dest, "wb") as f:
            _shutil.copyfileobj(resp, f, length=65536)
        return
    except Exception as e1:
        try:
            if dest.exists():
                dest.unlink()
        except Exception:
            pass
        proc = _sub.run(
            ["curl.exe", "-L", "--connect-timeout", "10", "--max-time", str(int(timeout * 2)),
             "-sS", "-o", str(dest), url],
            capture_output=True, timeout=int(timeout * 2) + 5,
            creationflags=getattr(_sub, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode != 0 or not dest.is_file() or dest.stat().st_size == 0:
            raise e1


def _sha256_bytes(b: bytes) -> str:
    return _hashlib.sha256(b).hexdigest()


def _sha256_file(p: _Path) -> str:
    h = _hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _manifest_urls(data_root: _Path | None = None) -> list:
    urls = []
    # 用户可在数据目录放 update_channel.json 自定义通道
    candidates = []
    if data_root is not None:
        candidates.append(data_root / "update_channel.json")
    try:
        candidates.append(_os.environ.get("LOCALAPPDATA", "") and
                          _Path(_os.environ.get("LOCALAPPDATA")) / "WenWenWorkbench" / "update_channel.json")
    except Exception:
        pass
    for cf in candidates:
        if not cf:
            continue
        try:
            if _Path(cf).is_file():
                j = _json.loads(_Path(cf).read_text(encoding="utf-8"))
                arr = j.get("manifest_urls")
                if isinstance(arr, list) and arr:
                    urls.extend(str(u) for u in arr if str(u).startswith("https://"))
        except Exception:
            pass
    if not urls:
        urls = list(DEFAULT_MANIFEST_URLS)
    # 去重保序
    out = []
    for u in urls:
        if u and u not in out:
            out.append(u)
    return out


def _fetch_manifest(data_root: _Path | None = None) -> tuple[dict | None, str | None]:
    urls = _manifest_urls(data_root)
    errs = []
    for u in urls:
        try:
            raw = _download_bytes(u, timeout=10.0)
            j = _json.loads(raw.decode("utf-8-sig"))
            if not isinstance(j, dict) or not j.get("version"):
                errs.append("清单格式不正确")
                continue
            return j, None
        except Exception as e:
            errs.append(_friendly_net_err(e))
    return None, (errs[-1] if errs else "无法获取更新清单")


def get_state() -> dict:
    with _LOCK:
        st = dict(_STATE)
    st["ok"] = True
    return st


def check_update(data_root: _Path | None = None, app_root: _Path | None = None) -> dict:
    with _LOCK:
        if _STATE["phase"] in ("checking", "downloading"):
            return {"ok": False, "busy": True, "error": "正在检查更新，请稍候…"}
        _STATE["phase"] = "checking"
        _STATE["error"] = None
    try:
        import importlib.util as _iu
        core = _sys.modules.get("ww_product_core")
        if core is None:
            core_path = _Path(__file__).resolve().parent / "ww_product_core.py"
            spec = _iu.spec_from_file_location("ww_product_core", str(core_path))
            core = _iu.module_from_spec(spec)
            spec.loader.exec_module(core)
        cur_ver = core.get_version()
        man, err = _fetch_manifest(data_root)
        if man is None:
            res = {"ok": False, "error": err or "无法获取更新信息", "current": cur_ver}
        else:
            latest = str(man.get("version")).strip().lstrip("vV")
            has = parse_version(latest) > parse_version(cur_ver)
            # 自动将 raw 地址也补成 package_urls 回退源（若清单只写了相对文件名）
            pkg_urls = list(man.get("package_urls") or [])
            pkg_file = str(man.get("package") or f"packages/v{latest}.zip")
            if not pkg_urls:
                pkg_urls = [
                    f"https://cdn.jsdelivr.net/gh/{REPO_OWNER}/{REPO_NAME}@{REPO_BRANCH}/{pkg_file}",
                    f"https://raw.githubusercontent.com/{REPO_OWNER}/{REPO_NAME}/{REPO_BRANCH}/{pkg_file}",
                ]
            res = {
                "ok": True,
                "current": cur_ver,
                "latest": latest,
                "has_update": has,
                "notes": str(man.get("notes") or man.get("changelog") or "常规稳定性改进与安全修复"),
                "package_size": int(man.get("size") or 0),
                "package_urls": pkg_urls,
                "sha256": str(man.get("sha256") or "").lower().strip(),
                "checked_at": _now_str(),
            }
            res = {k: v for k, v in res.items() if v is not None}
        with _LOCK:
            _STATE.update({
                "phase": "idle",
                "last_check": res,
                "checked_at": res.get("checked_at") or _now_str(),
                "message": ("发现新版本 v" + str(res.get("latest"))) if res.get("has_update") else ("当前已是最新版本 v" + str(cur_ver) if res.get("ok") else ""),
                "error": res.get("error"),
            })
        return res
    except Exception as e:
        with _LOCK:
            _STATE.update({"phase": "idle", "error": f"检查更新异常：{type(e).__name__}"})
        return {"ok": False, "error": f"检查更新未完成：{type(e).__name__}"}


def validate_package_entry(rel_name: str) -> tuple[bool, str]:
    """严格白名单校验 zip 内单个条目是否允许更新。返回 (是否允许, 规范化相对路径或原因)。"""
    name = str(rel_name or "").replace("\\", "/").strip()
    if not name or name.endswith("/"):
        return False, ""
    if name.startswith("/") or ":" in name or name.startswith("~"):
        return False, f"非法绝对路径：{name}"
    parts = name.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return False, f"非法相对路径：{name}"
    norm = "/".join(parts)
    low = norm.lower()

    if low == "manifest.json":
        return True, "__META__"  # 包内清单允许存在，但不落盘到程序目录
    if low.startswith("data/") or low.startswith("logs/") or "__pycache__" in low:
        return False, f"为保护用户数据，禁止更新目录/缓存文件：{norm}"
    if norm in _ALLOWED_TOP_FILES:
        return True, norm
    if norm.startswith("_internal/"):
        base = parts[-1].lower()
        if base in _FORBIDDEN_NAMES or base.endswith((".db", ".sqlite", ".exe", ".dll", ".log", ".key", ".pem")):
            return False, f"为保护配置/密钥/数据库/二进制安全，禁止更新该文件：{norm}"
        ext = _Path(base).suffix.lower()
        if ext in _ALLOWED_EXTS:
            return True, norm
        return False, f"不支持的更新文件类型：{norm}"
    return False, f"不在允许更新范围内的路径：{norm}"


def _lf_bytes(b: bytes) -> bytes:
    """统一换行为 LF 后计算哈希，兼容 GitHub raw/CRLF 传输差异。"""
    t = b.decode("utf-8-sig")
    return t.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")


def _fetch_first_ok(urls: list, download_fn) -> bytes:
    last_e = None
    for u in urls:
        try:
            b = download_fn(u)
            if b and len(b) > 0:
                return b
        except Exception as e:
            last_e = e
    raise OSError(str(last_e) if last_e else "no url available")


def _parse_patchv1(t: str) -> list:
    t = t.replace("\r\n", "\n").replace("\r", "\n")
    if not t.startswith("PATCHV1\n"):
        raise ValueError("bad patch header")
    lines = t.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    pos = 1
    out = []
    while pos < len(lines):
        if lines[pos] != "===OLD===":
            raise ValueError("missing OLD marker")
        pos += 1
        ob = []
        while pos < len(lines) and lines[pos] != "===NEW===":
            ob.append(lines[pos])
            pos += 1
        if pos >= len(lines):
            raise ValueError("missing NEW marker")
        pos += 1
        nb = []
        while pos < len(lines) and lines[pos] != "===END===":
            nb.append(lines[pos])
            pos += 1
        if pos >= len(lines):
            raise ValueError("missing END marker")
        pos += 1
        out.append({"old": "\n".join(ob), "new": "\n".join(nb)})
    return out


def prepare_text_spec(man: dict, app_root: _Path, staging_dir: _Path, download_fn) -> tuple[bool, dict | str]:
    """基于纯文本源码 + 锚点补丁的增量更新（清单 files_spec 驱动）。

    每一项: {"rel": 相对路径, "kind": "raw"|"patch", "sha256_lf": 目标LF字节sha256, "urls": [url1, url2]}
    - raw:   urls 指向源文件文本，下载后直接写入 staging；
    - patch: urls 指向 {"edits": [{"old":..., "new":...}, ...]} 补丁 JSON，对本地原文件应用锚点替换。
    所有落盘文件均做白名单校验与 LF 规范化 sha256 核验，任何一项不符立即中止且不写回原目录。
    """
    try:
        specs = man.get("files_spec") or []
        if not isinstance(specs, list) or not specs:
            return False, "更新清单 files_spec 为空"
        if staging_dir.exists():
            _shutil.rmtree(staging_dir)
        staging_dir.mkdir(parents=True, exist_ok=True)
        files_hash = {}
        for item in specs:
            rel = str((item or {}).get("rel") or "")
            ok, norm = validate_package_entry(rel)
            if not ok or norm in ("", "__META__"):
                return False, f"清单包含不允许更新的路径：{rel}"
            want_sha = str(item.get("sha256_lf") or "").strip().lower()
            kind = str(item.get("kind") or "raw").lower()
            part_lists = item.get("part_urls") or []
            if kind in ("raw_parts", "patch_parts"):
                plist = list(item.get("part_urls") or [])
                if not plist or not isinstance(plist, list) or not plist[0]:
                    return False, f"分片清单为空：{norm}"
                chunks = []
                for grp in plist:
                    grp_urls = [str(x) for x in (grp if isinstance(grp, list) else [grp])]
                    chunks.append(_fetch_first_ok(grp_urls, download_fn))
                joined_raw = b"".join(chunks)
                raw_bytes = joined_raw
            else:
                urls = list(item.get("urls") or [])
                if not urls:
                    return False, f"清单缺少下载地址：{norm}"
                raw_bytes = _fetch_first_ok(urls, download_fn)

            if kind in ("raw", "raw_parts"):
                content_lf = _lf_bytes(raw_bytes)
            elif kind in ("patch", "patch_parts"):
                try:
                    ptxt = raw_bytes.decode("utf-8-sig")
                    if ptxt.lstrip().startswith("PATCHV1"):
                        edits = _parse_patchv1(ptxt)
                    else:
                        patch_obj = _json.loads(ptxt)
                        edits = patch_obj.get("edits") or []
                except Exception:
                    return False, f"补丁文件解析失败：{norm}"
                local_path = _Path(app_root) / norm
                if not local_path.is_file():
                    return False, f"本机缺少基础文件（请先用安装包安装一次）：{norm}"
                cur_text = _lf_bytes(local_path.read_bytes()).decode("utf-8")
                for ed in edits:
                    old_s = str(ed.get("old") or "").replace("\r\n", "\n")
                    new_s = str(ed.get("new") or "").replace("\r\n", "\n")
                    if not old_s or cur_text.count(old_s) != 1:
                        return False, f"基础版本与补丁锚点不匹配（请先用新版安装包覆盖安装一次）：{norm}"
                    cur_text = cur_text.replace(old_s, new_s, 1)
                content_lf = cur_text.encode("utf-8")
            else:
                return False, f"未知更新项类型：{kind}"

            got_sha = _sha256_bytes(content_lf)
            if want_sha and got_sha != want_sha:
                return False, f"更新文件校验和不一致，已安全中止（原软件未改动）：{norm}"
            out_p = staging_dir / norm
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_bytes(content_lf)
            files_hash[norm] = got_sha
        return True, {"version": man.get("version"), "files": files_hash}
    except Exception as e:
        return False, f"应用更新包准备失败：{type(e).__name__}"


def prepare_package(zip_path: _Path, staging_dir: _Path, expected_sha256: str = "") -> tuple[bool, dict | str]:
    """校验 zip 的 sha256、解包到全新 staging_dir 并校验包内 manifest 与每个文件 sha256。"""
    try:
        if expected_sha256:
            actual = _sha256_file(zip_path)
            if actual.lower() != expected_sha256.lower():
                return False, f"更新包完整性校验失败（SHA256 不一致），已中止更新，原软件未做任何改动"
        if staging_dir.exists():
            _shutil.rmtree(staging_dir)
        staging_dir.mkdir(parents=True, exist_ok=True)

        with _zip.ZipFile(zip_path, "r") as zf:
            names = zf.namelist()
            if "manifest.json" not in names:
                return False, "更新包内缺少 manifest.json 文件清单，无法安全更新"
            manifest_bytes = zf.read("manifest.json")
            pkg_manifest = _json.loads(manifest_bytes.decode("utf-8"))
            files_map = pkg_manifest.get("files")
            if not isinstance(files_map, dict) or not files_map:
                return False, "更新包文件清单为空或格式错误"

            # 先遍历 zip 所有真实条目做白名单检查
            for raw_name in names:
                ok, norm = validate_package_entry(raw_name)
                if raw_name.endswith("/"):
                    continue
                if not ok:
                    return False, f"更新包包含被安全策略拒绝的文件：{norm}"
                if norm == "__META__":
                    continue
                if norm not in files_map:
                    return False, f"更新包文件未在清单中登记：{norm}"

            # 逐个登记文件解压、写盘并核对 sha256
            for rel_path, expected_file_hash in files_map.items():
                ok, norm = validate_package_entry(rel_path)
                if not ok or norm in ("__META__", ""):
                    return False, f"清单包含非法文件路径：{rel_path}"
                data = zf.read(rel_path)
                if str(expected_file_hash).strip() and _sha256_bytes(data).lower() != str(expected_file_hash).lower():
                    return False, f"文件校验和不匹配：{norm}"
                out_p = staging_dir / norm
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_bytes(data)

        return True, pkg_manifest
    except _zip.BadZipFile:
        return False, "下载的更新包已损坏（不是有效的压缩包），已中止"
    except Exception as e:
        return False, f"解析更新包失败：{type(e).__name__}: {e}"


def prepare_json_package(pkg_path: _Path, staging_dir: _Path, expected_sha256: str = "") -> tuple[bool, dict | str]:
    """纯文本 JSON 增量包格式：{ "version": "1.7.0", "files": { "<rel>": {"sha256": "...", "b64": "..."} } }"""
    import base64 as _b64
    try:
        raw = pkg_path.read_bytes()
        if expected_sha256 and _sha256_bytes(raw).lower() != expected_sha256.lower():
            return False, "更新包完整性校验失败（SHA256 不一致），已中止"
        j = _json.loads(raw.decode("utf-8"))
        files_map = j.get("files")
        if not isinstance(files_map, dict) or not files_map:
            return False, "更新包 files 清单为空或格式错误"
        if staging_dir.exists():
            _shutil.rmtree(staging_dir)
        staging_dir.mkdir(parents=True, exist_ok=True)
        for rel_path, spec in files_map.items():
            ok, norm = validate_package_entry(rel_path)
            if not ok or norm in ("__META__", ""):
                return False, f"更新包包含被拒绝的文件：{norm}"
            b64s = (spec or {}).get("b64") if isinstance(spec, dict) else None
            want_h = str((spec or {}).get("sha256") or "").strip() if isinstance(spec, dict) else ""
            if not b64s:
                return False, f"更新包文件内容缺失：{norm}"
            data = _b64.b64decode(b64s.encode("ascii"))
            if want_h and _sha256_bytes(data).lower() != want_h.lower():
                return False, f"文件哈希校验不一致：{norm}"
            out_p = staging_dir / norm
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_bytes(data)
        return True, {"version": j.get("version"), "files": {k: (v or {}).get("sha256", "") for k, v in files_map.items()}}
    except Exception as e:
        return False, f"解析 JSON 更新包失败：{type(e).__name__}"


def _render_ps1(app_root: _Path, staging_dir: _Path, backup_root: _Path, log_path: _Path, rel_json: str, version_to: str) -> str:
    def psq(s) -> str:
        return "'" + str(s).replace("'", "''") + "'"
    ar = psq(app_root)
    st = psq(staging_dir)
    bk = psq(backup_root)
    lp = psq(log_path)
    tpl = r"""# Auto-generated by ww_soft_update.py
$ErrorActionPreference = 'Stop'
$AppRoot = __AR__
$Staging = __ST__
$BackupDir = __BK__
$LogPath = __LP__
$RelFiles = ConvertFrom-Json @'
__RELS__
'@

function Write-UpdLog($msg) {
    $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $msg"
    Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8
}

Start-Sleep -Seconds 2
Write-UpdLog "开始应用更新到 v__VER__，程序目录：$AppRoot"

$mainProcs = @(Get-CimInstance Win32_Process -Filter "Name = '雯助手.exe'" | Where-Object {
    $_.CommandLine -notmatch '--service' -and ($_.ExecutablePath -eq (Join-Path $AppRoot '雯助手.exe') -or $AppRoot -eq (Split-Path $_.ExecutablePath -Parent))
})

foreach ($rel in $RelFiles) {
    $src = Join-Path $AppRoot $rel
    $dstBak = Join-Path $BackupDir $rel
    if (Test-Path -LiteralPath $src) {
        New-Item -ItemType Directory -Force -Path (Split-Path $dstBak -Parent) | Out-Null
        Copy-Item -LiteralPath $src -Destination $dstBak -Force
    }
}
Write-UpdLog "旧文件已备份到 $BackupDir"

foreach ($p in $mainProcs) {
    try { Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop } catch { Write-UpdLog "停止进程提示：$($_.Exception.Message)" }
}
Start-Sleep -Seconds 2

$replaced = @()
$failed = $null
foreach ($rel in $RelFiles) {
    $s = Join-Path $Staging $rel
    $d = Join-Path $AppRoot $rel
    try {
        New-Item -ItemType Directory -Force -Path (Split-Path $d -Parent) | Out-Null
        $okCopy = $false
        for ($i = 0; $i -lt 4; $i++) {
            try { Copy-Item -LiteralPath $s -Destination $d -Force -ErrorAction Stop; $okCopy = $true; break }
            catch { Start-Sleep -Milliseconds 800 }
        }
        if (-not $okCopy) { throw "复制文件失败：$rel" }
        $replaced += $rel
    } catch {
        $failed = $_.Exception.Message
        break
    }
}

if ($failed) {
    Write-UpdLog "更新失败，开始回滚旧文件：$failed"
    foreach ($rel in $replaced) {
        $bak = Join-Path $BackupDir $rel
        if (Test-Path -LiteralPath $bak) {
            try { Copy-Item -LiteralPath $bak -Destination (Join-Path $AppRoot $rel) -Force } catch {}
        }
    }
    Write-UpdLog "已回滚完成"
} else {
    Write-UpdLog "全部文件替换成功，版本 v__VER__"
}

Get-ChildItem -LiteralPath (Join-Path $AppRoot '_internal\大区看板\__pycache__') -Filter 'ww_*' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue

$exePath = Join-Path $AppRoot '雯助手.exe'
if (Test-Path -LiteralPath $exePath) {
    Start-Process -FilePath $exePath -WorkingDirectory $AppRoot
    Write-UpdLog "主程序已重新启动"
} else {
    Write-UpdLog "未找到主程序 $exePath"
}
"""
    return (tpl.replace("__AR__", ar).replace("__ST__", st).replace("__BK__", bk)
            .replace("__LP__", lp).replace("__RELS__", rel_json).replace("__VER__", version_to))


def apply_update(app_root: _Path, data_root: _Path) -> dict:
    app_root = _Path(app_root)
    data_root = _Path(data_root)
    with _LOCK:
        if _STATE["phase"] in ("downloading", "applying"):
            return {"ok": False, "busy": True, "error": "正在下载或安装更新，请勿重复点击"}
        _STATE["phase"] = "downloading"
        _STATE["message"] = "正在连接更新服务器获取最新版本…"
        _STATE["error"] = None

    work_root = data_root / "updates"
    work_root.mkdir(parents=True, exist_ok=True)
    tmp_zip = work_root / "download_latest.zip"
    try:
        # 1. 先获取最新清单
        man, err = _fetch_manifest(data_root)
        if man is None:
            with _LOCK:
                _STATE.update({"phase": "idle", "error": err})
            return {"ok": False, "error": err or "无法获取云端版本信息"}

        latest = str(man.get("version") or "").strip().lstrip("vV")
        cur_ver = "1.6.3"
        for vc in (app_root / "VERSION.txt", app_root / "version.txt"):
            if vc.is_file():
                tv = vc.read_text(encoding="utf-8").strip().lstrip("vV").strip()
                if tv:
                    cur_ver = tv
                    break
        if not latest:
            raise ValueError("清单缺少版本号")
        if parse_version(latest) <= parse_version(cur_ver):
            with _LOCK:
                _STATE.update({"phase": "idle", "message": f"当前已是最新版本 v{cur_ver}", "error": None})
            return {"ok": False, "already_latest": True, "error": f"当前已是最新版本 v{cur_ver}，无需更新"}

        with _LOCK:
            _STATE["message"] = f"发现新版本 v{latest}，正在下载更新包…"
        staging_dir = work_root / f"staging_v{latest}"
        if man.get("files_spec"):
            ok, info = prepare_text_spec(man, app_root, staging_dir, _download_bytes)
            if not ok:
                with _LOCK:
                    _STATE.update({"phase": "idle", "error": str(info)})
                return {"ok": False, "error": str(info)}
        elif man.get("part_urls"):
            import importlib.util as _iu_bp
            bp_path = _Path(__file__).resolve().parent / "ww_bundle_pkg.py"
            spec_bp = _iu_bp.spec_from_file_location("ww_bundle_pkg", str(bp_path))
            bp_mod = _iu_bp.module_from_spec(spec_bp)
            spec_bp.loader.exec_module(bp_mod)
            try:
                ok = True
                info = bp_mod.download_and_unpack(man, staging_dir, validate_package_entry, _download_bytes)
            except Exception as bexc:
                ok, info = False, str(bexc)
            if not ok:
                with _LOCK:
                    _STATE.update({"phase": "idle", "error": str(info)})
                return {"ok": False, "error": str(info)}
        else:
            pkg_urls = list(man.get("package_urls") or [])
            pkg_rel = str(man.get("package") or f"packages/v{latest}.zip")
            if not pkg_urls:
                pkg_urls = [
                    f"https://cdn.jsdelivr.net/gh/{REPO_OWNER}/{REPO_NAME}@{REPO_BRANCH}/{pkg_rel}",
                    f"https://raw.githubusercontent.com/{REPO_OWNER}/{REPO_NAME}/{REPO_BRANCH}/{pkg_rel}",
                ]
            got_file = False
            for u in pkg_urls:
                try:
                    _download_to_file(u, tmp_zip, timeout=60.0)
                    got_file = True
                    break
                except Exception as dl_e:
                    dl_err = dl_e
            if not got_file:
                with _LOCK:
                    _STATE.update({"phase": "idle", "error": "下载失败"})
                return {"ok": False, "error": "更新包下载失败，请检查网络后重试"}
            head_bytes = tmp_zip.read_bytes()[:4]
            if head_bytes[:2] == b"PK":
                ok, info = prepare_package(tmp_zip, staging_dir, str(man.get("sha256") or ""))
            else:
                ok, info = prepare_json_package(tmp_zip, staging_dir, str(man.get("sha256") or ""))
            if not ok:
                with _LOCK:
                    _STATE.update({"phase": "idle", "error": str(info)})
                return {"ok": False, "error": str(info)}
        pkg_manifest = info
        files_map = pkg_manifest.get("files") or {}
        # 3. 包内声明的 version 必须与外层一致（防版本错配）
        declared_ver = str(pkg_manifest.get("version") or latest).strip().lstrip("vV")
        if declared_ver != latest:
            with _LOCK:
                _STATE.update({"phase": "idle", "error": "升级包版本号与清单不一致，已安全中止"})
            return {"ok": False, "error": "升级包版本号与更新清单不一致，为保护数据已中止更新"}

        # 4. 备份目录与替换脚本（脚本内也会先备份再覆盖，双重保险）
        ts = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_dir = work_root / "backups" / f"{ts}_v{cur_ver}_to_v{latest}"
        rel_files = []
        for k in files_map.keys():
            _, norm = validate_package_entry(k)
            if norm and norm != "__META__":
                rel_files.append(norm.replace("/", "\\"))

        rel_json = _json.dumps(rel_files, ensure_ascii=False)
        log_path = work_root / "last_apply.log"
        ps1_path = work_root / f"apply_update_v{latest}.ps1"
        ps1_path.write_text(_render_ps1(app_root, staging_dir, backup_dir, log_path, rel_json, latest), encoding="utf-8-sig")

        with _LOCK:
            _STATE["message"] = f"v{latest} 校验通过，正在重启软件完成更新…"
            _STATE["error"] = None

        # 5. 脱离当前服务进程启动独立 PowerShell 执行替换并重启
        _sub.Popen(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", str(ps1_path)],
            cwd=str(work_root),
            creationflags=(getattr(_sub, "CREATE_NO_WINDOW", 0) | getattr(_sub, "DETACHED_PROCESS", 0)),
            close_fds=True,
        )
        with _LOCK:
            _STATE["phase"] = "idle"
        return {
            "ok": True,
            "restarting": True,
            "from_version": cur_ver,
            "target_version": latest,
            "files": len(rel_files),
            "message": f"更新包校验通过（共 {len(rel_files)} 个文件），软件将在 2 秒内自动重启升级，原配置、密钥与经营数据不受影响。",
        }
    except Exception as e:
        with _LOCK:
            _STATE.update({"phase": "idle", "error": f"更新中止：{type(e).__name__}"})
        return {"ok": False, "error": f"更新未执行成功：{type(e).__name__}，现有软件和数据未受影响"}
