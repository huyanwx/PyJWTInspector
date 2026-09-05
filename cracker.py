"""JWT 字典爆破模块.

支持:
- 字典文件 / 内置弱口令字典
- 5 种密钥编码模式: UTF-8 / Base64 / Hex / MD5 / 16-MD5
- 多线程并发 (基于 ThreadPoolExecutor)
- 实时进度回调 (进度条 / 状态文本)
- 停止标志 (Stop flag)
- 写入 fuzz 文件以支持 Intruder 等大型字典分片读取
"""

from __future__ import annotations

import hashlib
import os
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Callable, Iterable, List, Optional, Tuple

from jwt_codec import (
    _b64url_encode,
    compute_hmac_signature,
    encode_secret,
    split_token,
)


BUILTIN_WEAK_DICT = [
    "", " ", "secret", "password", "123456", "12345678", "admin",
    "root", "qwerty", "letmein", "welcome", "monkey", "dragon",
    "your-256-bit-secret", "your-secret-key", "jwt-secret", "jwt_secret",
    "default", "changeme", "test", "test123", "key", "private",
    "shhhhh", "mysecret", "my-secret", "abc123", "super-secret-key",
    "secretkey", "hs256-secret", "rs256-secret", "supersecret",
]


ProgressCB = Callable[[int, int, str], None]   # (current, total, latest_candidate)


@dataclass
class CrackConfig:
    dict_path: Optional[str] = None      # None -> 使用内置弱口令
    encrypt_mode: str = "UTF-8"           # UTF-8 / Base64 / Hex / MD5 / 16MD5 / ALL
    alg: str = "HS256"
    threads: int = max(2, (os.cpu_count() or 4) * 2)
    fuzz_file: Optional[str] = None       # 传入时启用大字典流式读取


@dataclass
class CrackResult:
    success: bool
    secret: Optional[str] = None
    matched_mode: Optional[str] = None
    tried: int = 0
    elapsed: float = 0.0


# ====================================================================
#                          核心爆破函数
# ====================================================================

def _try_one(token: str, secret: str, cfg: CrackConfig, header_b64: str, payload_b64: str) -> Optional[str]:
    """对单个 candidate secret 进行验证. 返回匹配的编码模式或 None."""
    modes: Iterable[str]
    if cfg.encrypt_mode == "ALL":
        modes = ("UTF-8", "Base64", "Hex", "MD5", "16MD5")
    else:
        modes = (cfg.encrypt_mode,)

    for mode in modes:
        try:
            expected = compute_hmac_signature(header_b64, payload_b64, secret, cfg.alg, mode)
        except Exception:
            continue
        if expected == token.rsplit(".", 1)[1]:
            return mode
    return None


# ====================================================================
#                       字典读取
# ====================================================================

def _iter_dict(cfg: CrackConfig) -> Iterable[str]:
    """从 fuzz 文件 / 内置字典 / 普通 txt 字典生成 candidate 流."""
    if not cfg.dict_path:
        yield from BUILTIN_WEAK_DICT
        return

    path = cfg.dict_path
    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8", errors="ignore") as fp:
        for line in fp:
            line = line.rstrip("\r\n").rstrip("\n")
            if not line:
                continue
            yield line


def _count_lines(cfg: CrackConfig) -> int:
    """估算总行数, 用于进度条百分比显示. 不可知时返回 0 (UI 上处理成不定进度)."""
    if not cfg.dict_path:
        return len(BUILTIN_WEAK_DICT)
    try:
        with open(cfg.dict_path, "rb") as fp:
            return sum(1 for _ in fp)
    except Exception:
        return 0


# ====================================================================
#                       主入口
# ====================================================================

def crack_token(token: str, cfg: CrackConfig,
                progress_cb: Optional[ProgressCB] = None,
                stop_flag: Optional[Callable[[], bool]] = None) -> CrackResult:
    """执行字典爆破. progress_cb 与 stop_flag 用于 UI 联动."""
    try:
        header_b64, payload_b64, _ = split_token(token)
    except Exception as exc:
        return CrackResult(success=False, tried=0, elapsed=0.0)

    start = time.time()
    tried = 0
    total = _count_lines(cfg) or 0

    # 流式生成 candidate + 线程池消费
    def _worker(candidate: str) -> Optional[Tuple[str, str]]:
        matched_mode = _try_one(token, candidate, cfg, header_b64, payload_b64)
        if matched_mode:
            return candidate, matched_mode
        return None

    pool = ThreadPoolExecutor(max_workers=cfg.threads)
    futures = []
    found: Optional[Tuple[str, str]] = None

    try:
        for candidate in _iter_dict(cfg):
            if stop_flag and stop_flag():
                break
            tried += 1
            fut = pool.submit(_worker, candidate)
            futures.append(fut)
            # 控制队列长度, 防止内存膨胀
            if len(futures) > cfg.threads * 16:
                for done in futures:
                    r = done.result()
                    if r is not None:
                        found = r
                        break
                    if progress_cb:
                        progress_cb(tried, total, candidate)
                futures = []
                if found:
                    break
            # 立即回收已完成的任务, 实时触发进度回调
            while futures and futures[0].done():
                first = futures.pop(0)
                r = first.result()
                if r is not None:
                    found = r
                    break
                if progress_cb:
                    progress_cb(tried, total, candidate)
            if found:
                break

        # 收尾: 等待队列清空
        for fut in futures:
            r = fut.result()
            if r is not None:
                found = r
                break
            if progress_cb:
                progress_cb(tried, total, "")
    finally:
        # Python 3.8 没有 cancel_futures, 需要手动取消
        for fut in futures:
            if not fut.done():
                fut.cancel()
        pool.shutdown()

    elapsed = time.time() - start
    if found:
        return CrackResult(success=True, secret=found[0],
                           matched_mode=found[1], tried=tried, elapsed=elapsed)
    return CrackResult(success=False, tried=tried, elapsed=elapsed)


# ====================================================================
#                       字符枚举 (单线程, 仅短长度)
# ====================================================================

def gen_char_dict(chars: str, min_len: int, max_len: int, out_path: str,
                  progress_cb: Optional[ProgressCB] = None) -> int:
    """生成字符组合字典, 写到 out_path. 返回写入条数."""
    total = 0
    for length in range(min_len, max_len + 1):
        total += len(chars) ** length

    written = 0
    with open(out_path, "w", encoding="utf-8") as fp:
        def _walk(prefix: str, depth: int) -> None:
            nonlocal written
            if depth == 0:
                fp.write(prefix + "\n")
                written += 1
                if progress_cb and written % 1024 == 0:
                    progress_cb(written, total, prefix)
                return
            for c in chars:
                _walk(prefix + c, depth - 1)
        for length in range(min_len, max_len + 1):
            _walk("", length)
    if progress_cb:
        progress_cb(written, total, "")
    return written


__all__ = ["CrackConfig", "CrackResult", "crack_token", "gen_char_dict",
           "BUILTIN_WEAK_DICT"]