# -*- coding: utf-8 -*-
"""纯文本分片增量更新包打包与解析（配合 GitHub Contents API + CDN 使用）。

格式：将 {相对路径: 原始字节} 打包并整体 zlib 压缩，得到紧凑二进制，
转为 base64 字符串后按固定长度切成若干纯 ASCII 分片上传，便于通过只接受文本内容的
GitHub MCP/API 上传无损分发；客户端下载所有分片后拼回完整包并逐文件核验 SHA256。
"""
from __future__ import annotations

import base64
import hashlib
import struct
import zlib
from pathlib import Path


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def build_bundle_bytes(files: dict) -> bytes:
    out = bytearray(b"WWB1")
    out.extend(struct.pack(">I", len(files)))
    for rel, content in files.items():
        rp = str(rel).replace("\\", "/").encode("utf-8")
        out.extend(struct.pack(">H", len(rp)))
        out.extend(rp)
        out.extend(_sha(content).encode("ascii"))
        out.extend(struct.pack(">I", len(content)))
        out.extend(content)
    return zlib.compress(bytes(out), 9)


def bundle_b64_parts(files: dict, part_chars: int = 28000) -> list[str]:
    raw = build_bundle_bytes(files)
    b64 = base64.b64encode(raw).decode("ascii")
    return [b64[i:i + part_chars] for i in range(0, len(b64), part_chars)]


def parse_b64_bundle(b64_text: str) -> tuple[dict, str, str]:
    """解析 base64 分片拼接串，返回 ({相对路径: 字节}, 版本提示, b64串sha256)。"""
    clean = "".join(ch for ch in str(b_re_text := b64_text or "") for ch in [ch] if ch.isalnum() or ch in "+/=")
    b64_sha = hashlib.sha256(clean.encode("ascii")).hexdigest()
    comp = base64.b64decode(clean.encode("ascii"))
    raw = zlib.decompress(comp)
    if raw[:4] != b"WWB1":
        raise ValueError("更新包数据标识不正确")
    count = struct.unpack(">I", raw[4:8])[0]
    pos = 8
    files = {}
    for _ in range(count):
        plen = struct.unpack(">H", raw[pos:pos + 2])[0]
        pos += 2
        rel = raw[pos:pos + plen].decode("utf-8")
        pos += plen
        sha_hex = raw[pos:pos + 64].decode("ascii")
        pos += 64
        dlen = struct.unpack(">I", raw[pos:pos + 4])[0]
        pos += 4
        content = raw[pos:pos + dlen]
        pos += dlen
        if _sha(content) != sha_hex:
            raise ValueError(f"文件完整性校验失败: {rel}")
        files[rel] = content
    return files, b64_sha


def download_and_unpack(man: dict, staging_dir: Path, validate_entry_fn, download_text_fn) -> dict:
    """下载全部分片（带备用源回退）、解析 bundle、白名单校验并写入 staging_dir。"""
    part_urls = list(man.get("part_urls") or [])
    raw_urls = list(man.get("part_raw_urls") or [])
    if not part_urls:
        raise ValueError("更新清单缺少分片地址 part_urls")

    pieces = []
    for i, u in enumerate(part_urls):
        urls_try = [str(u)]
        if i < len(raw_urls):
            urls_try.append(str(raw_urls[i]))
        got_text = None
        last_err = None
        for u_try in urls_try:
            try:
                b = download_text_fn(u_try)
                txt = b.decode("utf-8") if isinstance(b, (bytes, bytearray)) else str(b)
                clean_txt = "".join(ch for ch in txt if ch.isalnum() or ch in "+/=")
                if len(clean_txt) > 0 and len(clean_txt) % 4 == 0:
                    got_text = clean_txt
                    break
            except Exception as e:
                last_err = e
        if got_text is None:
            raise ValueError(f"第 {i + 1} 个更新分片下载失败: {type(last_err).__name__ if last_err else 'empty'}")
        pieces.append(got_text)

    full_b64 = "".join(pieces)
    want_b64_sha = str(man.get("b64_sha256") or "").strip().lower()
    files, got_sha = parse_b64_bundle(full_b64)
    if want_b64_sha and got_sha != want_b64_sha:
        raise ValueError("更新包整体哈希与清单不一致，已安全中止")

    if staging_dir.exists():
        import shutil as _sh
        _sh.rmtree(staging_dir)
    staging_dir.mkdir(parents=True, exist_ok=True)

    hashes_out = {}
    for rel, content in files.items():
        ok, norm = validate_entry_fn(rel)
        if not ok or norm in ("", "__META__"):
            raise ValueError(f"更新包包含被安全策略拒绝的路径: {rel}")
        target = staging_dir / norm
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        hashes_out[norm] = _sha(content)

    return {"version": man.get("version"), "files": hashes_out, "count": len(files)}