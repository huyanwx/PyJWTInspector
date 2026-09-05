"""共模攻击优化版本 - 使用 gmpy2 加速大整数运算

相比纯 Python 版本：
- e=65537 从 10-20 分钟降到 30-60 秒
- Windows 原生支持

安装依赖：
    pip install gmpy2

使用方法：
    from vulns_optimized import common_modulus_fast
    candidates = common_modulus_fast(token1, token2)
"""

import hashlib
from typing import List, Dict, Any, Optional, Tuple

try:
    import gmpy2
    HAS_GMPY2 = True
except ImportError:
    HAS_GMPY2 = False
    import math

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding

from jwt_codec import _b64url_decode


# PKCS#1 v1.5 的 SHA-256 DigestInfo 前缀
_SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")
_SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71)


def _split(token: str) -> Tuple[str, str, str]:
    """分割 JWT token 为 header.payload.signature"""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT format")
    return parts[0], parts[1], parts[2]


def _emsa_pkcs1v15_sha256(digest: bytes, k: int) -> Optional[bytes]:
    """构造 EMSA-PKCS1-v1_5 编码 (SHA-256), 模数字节长度 k."""
    t = _SHA256_DIGEST_INFO + digest
    ps = k - len(t) - 3
    if ps < 8:
        return None
    return b"\x00\x01" + b"\xff" * ps + b"\x00" + t


def _fast_gcd(a: int, b: int) -> int:
    """快速 GCD 计算 - 优先使用 gmpy2"""
    if HAS_GMPY2:
        return int(gmpy2.gcd(a, b))
    else:
        return math.gcd(a, b)


def _fast_pow(base: int, exp: int, mod: Optional[int] = None) -> int:
    """快速幂运算 - 优先使用 gmpy2"""
    if HAS_GMPY2:
        if mod:
            return int(gmpy2.powmod(base, exp, mod))
        else:
            return int(gmpy2.mpz(base) ** exp)
    else:
        if mod:
            return pow(base, exp, mod)
        else:
            return base ** exp


def common_modulus_fast(token1: str, token2: str,
               e_values: Tuple[int, ...] = (3, 5, 17, 65537),
               progress_callback=None) -> List[Dict[str, Any]]:
    """共模攻击优化版 - 使用 gmpy2 加速

    Args:
        token1, token2: 同一私钥签发的两个 RS256 token
        e_values: 要尝试的公钥指数列表
        progress_callback: 进度回调 callback(e, total, message)

    Returns:
        候选公钥列表 [{"pem": str, "e": int, "bits": int}]

    性能对比（2048-bit RSA）：
        - 纯 Python e=65537: 10-20 分钟
        - gmpy2 e=65537: 30-60 秒
        - 无 gmpy2 时自动降级（会变慢）
    """
    if not HAS_GMPY2 and 65537 in e_values:
        if progress_callback:
            progress_callback(0, len(e_values),
                            "⚠️ 未安装 gmpy2，e=65537 会很慢！建议: pip install gmpy2")

    # 解析两个 token
    h1, p1, s1 = _split(token1)
    h2, p2, s2 = _split(token2)
    msg1 = (h1 + "." + p1).encode("ascii")
    msg2 = (h2 + "." + p2).encode("ascii")
    sig1, sig2 = _b64url_decode(s1), _b64url_decode(s2)

    if len(sig1) != len(sig2):
        return []

    k = len(sig1)  # 模数字节长度

    # 构造 EMSA-PKCS1-v1_5 编码消息
    em1 = _emsa_pkcs1v15_sha256(hashlib.sha256(msg1).digest(), k)
    em2 = _emsa_pkcs1v15_sha256(hashlib.sha256(msg2).digest(), k)

    if em1 is None or em2 is None:
        return []

    s1_int = int.from_bytes(sig1, "big")
    s2_int = int.from_bytes(sig2, "big")
    em1_int = int.from_bytes(em1, "big")
    em2_int = int.from_bytes(em2, "big")

    candidates: List[Dict[str, Any]] = []
    seen: set = set()

    for idx, e in enumerate(e_values, 1):
        if progress_callback:
            lib = "gmpy2" if HAS_GMPY2 else "Python"
            progress_callback(idx, len(e_values),
                            f"尝试 e={e} ({lib} 加速中...)")

        # 核心计算：n = gcd(s1^e - EM1, s2^e - EM2)
        # 使用快速幂和快速 GCD
        diff1 = _fast_pow(s1_int, e) - em1_int
        diff2 = _fast_pow(s2_int, e) - em2_int
        n = _fast_gcd(diff1, diff2)

        if n <= 1:
            continue

        # 去除小因子并验证
        pub = None
        for attempt in range(64):
            try:
                cand = rsa.RSAPublicNumbers(e, n).public_key()
                # 用真实签名验证
                cand.verify(sig1, msg1, padding.PKCS1v15(), hashes.SHA256())
                pub = cand
                break
            except Exception:
                # 尝试除以小素数
                divided = False
                for p in _SMALL_PRIMES:
                    if n % p == 0:
                        n //= p
                        divided = True
                        break
                if not divided:
                    break

        if pub is None or n in seen:
            continue

        seen.add(n)
        pem = pub.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("utf-8")

        candidates.append({
            "pem": pem,
            "e": e,
            "bits": n.bit_length()
        })

        if progress_callback:
            progress_callback(idx, len(e_values),
                            f"✅ 找到候选: e={e}, {n.bit_length()} bit")

    return candidates


def check_gmpy2_installation() -> Dict[str, Any]:
    """检查 gmpy2 安装状态"""
    result = {
        "installed": HAS_GMPY2,
        "recommendation": "",
        "install_command": "pip install gmpy2"
    }

    if HAS_GMPY2:
        result["recommendation"] = "✅ gmpy2 已安装，共模攻击将使用加速版本（30-60秒）"
    else:
        result["recommendation"] = (
            "⚠️ 未安装 gmpy2，e=65537 会很慢（10-20分钟）\n"
            "建议安装：pip install gmpy2"
        )

    return result


if __name__ == "__main__":
    # 测试
    status = check_gmpy2_installation()
    print(status["recommendation"])
