"""JWT 编解码与签名校验工具.

支持 HS256/HS384/HS512、RS256/RS384/RS512、ES256/ES384/ES512、none 算法,
以及 UTF-8 / Base64 / Hex / MD5 / 16-MD5 五种密钥编码模式.
所有方法尽量贴近 RFC 7519 与 PyJWT 的标准实现, 同时保留对历史/弱签名的兼容.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any, Dict, Optional, Tuple, Union

import jwt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


# ---------- 算法清单 ----------
HMAC_ALGS = ("HS256", "HS384", "HS512")
RSA_ALGS = ("RS256", "RS384", "RS512")
EC_ALGS = ("ES256", "ES384", "ES512")
SUPPORTED_ALGS = ("none",) + HMAC_ALGS + RSA_ALGS + EC_ALGS

# 算法 -> 摘要算法的映射, 用于生成签名
_DIGEST_MAP = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
    "RS256": hashlib.sha256,
    "RS384": hashlib.sha384,
    "RS512": hashlib.sha512,
    "ES256": hashlib.sha256,
    "ES384": hashlib.sha384,
    "ES512": hashlib.sha512,
}



class JWTCodecError(Exception):
    """JWT 编解码过程中的可恢复异常."""


# ===========================================================
#                       Base64 编解码
# ===========================================================

def _b64url_encode(raw: Union[bytes, str]) -> str:
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padding = 4 - len(text) % 4
    if padding != 4:
        text = text + ("=" * padding)
    return base64.urlsafe_b64decode(text.encode("ascii"))


def pretty_json(text: str) -> str:
    """将字符串尝试以格式化 JSON 输出, 失败则原样返回."""
    try:
        obj = json.loads(text)
        return json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True)
    except Exception:
        return text


# ===========================================================
#                       Token 解析
# ===========================================================

def split_token(token: str) -> Tuple[str, str, str]:
    """拆分 JWT 为 (header_b64, payload_b64, signature_b64)."""
    token = token.strip()
    if token.count(".") != 2:
        raise JWTCodecError("JWT 格式错误, 必须包含 header.payload.signature 三段")
    h, p, s = token.split(".")
    return h, p, s


def decode_segment(segment_b64: str) -> str:
    """Base64URL 解码, 并尽量以 UTF-8 解码失败时返回原 ASCII."""
    try:
        return _b64url_decode(segment_b64).decode("utf-8")
    except Exception:
        try:
            return _b64url_decode(segment_b64).decode("latin-1")
        except Exception:
            return ""


def decode_token(token: str) -> Dict[str, Any]:
    """解码整个 JWT, 返回 header/payload 的 JSON 对象与原始签名段."""
    h_b64, p_b64, s_b64 = split_token(token)
    header_raw = decode_segment(h_b64)
    payload_raw = decode_segment(p_b64)
    try:
        header_obj = json.loads(header_raw) if header_raw else {}
    except Exception:
        header_obj = {"raw": header_raw}
    try:
        payload_obj = json.loads(payload_raw) if payload_raw else {}
    except Exception:
        payload_obj = {"raw": payload_raw}
    return {
        "header_b64": h_b64,
        "payload_b64": p_b64,
        "signature_b64": s_b64,
        "header_raw": header_raw,
        "payload_raw": payload_raw,
        "header": header_obj,
        "payload": payload_obj,
    }


# ===========================================================
#                       密钥编码
# ===========================================================

def encode_secret(secret: str, mode: str) -> bytes:
    """根据编码模式返回真正用于签名的字节序列."""
    if secret is None:
        secret = ""
    if mode in ("UTF-8", "RAW", ""):
        return secret.encode("utf-8")
    if mode == "Base64":
        try:
            return base64.b64decode(secret)
        except Exception:
            # 兼容 Base64URL
            padding = 4 - len(secret) % 4
            if padding != 4:
                secret += "=" * padding
            return base64.urlsafe_b64decode(secret)
    if mode == "Hex":
        return bytes.fromhex(secret.strip())
    if mode == "MD5":
        return hashlib.md5(secret.encode("utf-8")).hexdigest().encode("utf-8")
    if mode in ("16MD5", "MD5-16"):
        return hashlib.md5(secret.encode("utf-8")).hexdigest()[8:24].encode("utf-8")
    raise JWTCodecError(f"未知的密钥编码模式: {mode}")


# ===========================================================
#                       编码 (生成 JWT)
# ===========================================================

def _sign_hmac(header_b64: str, payload_b64: str, secret: bytes, alg: str) -> str:
    digest = _DIGEST_MAP[alg]
    signing_input = (header_b64 + "." + payload_b64).encode("ascii")
    sig = hmac.new(secret, signing_input, digest).digest()
    return _b64url_encode(sig)


def encode_token(header: Dict[str, Any], payload: Dict[str, Any],
                 secret: str, alg: str, secret_mode: str = "UTF-8",
                 private_key_pem: Optional[str] = None) -> str:
    """从 Header / Payload / Secret 构造标准 JWT."""
    if alg == "none":
        header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")))
        payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")))
        return header_b64 + "." + payload_b64 + "."

    header = dict(header)
    header["alg"] = alg
    if header.get("typ") is None:
        header["typ"] = "JWT"

    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")))

    if alg in HMAC_ALGS:
        secret_bytes = encode_secret(secret, secret_mode)
        signature = _sign_hmac(header_b64, payload_b64, secret_bytes, alg)
        return header_b64 + "." + payload_b64 + "." + signature

    if alg in RSA_ALGS:
        if not private_key_pem:
            raise JWTCodecError(f"算法 {alg} 需要 RSA 私钥 (PEM)")
        priv = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
        if not isinstance(priv, rsa.RSAPrivateKey):
            raise JWTCodecError("提供的私钥不是 RSA 类型")
        signing_input = (header_b64 + "." + payload_b64).encode("ascii")
        digest = _DIGEST_MAP[alg]
        sig = priv.sign(signing_input, padding.PKCS1v15(), digest())
        return header_b64 + "." + payload_b64 + "." + _b64url_encode(sig)

    if alg in EC_ALGS:
        if not private_key_pem:
            raise JWTCodecError(f"算法 {alg} 需要 EC 私钥 (PEM)")
        priv = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
        if not isinstance(priv, ec.EllipticCurvePrivateKey):
            raise JWTCodecError("提供的私钥不是 EC 类型")
        signing_input = (header_b64 + "." + payload_b64).encode("ascii")
        digest = _DIGEST_MAP[alg]
        sig = priv.sign(signing_input, ec.ECDSA(digest()))
        return header_b64 + "." + payload_b64 + "." + _b64url_encode(sig)

    raise JWTCodecError(f"不支持的算法: {alg}")


# ===========================================================
#                       签名校验
# ===========================================================

def verify_token(token: str, secret: str, alg: str = "HS256",
                 secret_mode: str = "UTF-8",
                 public_key_pem: Optional[str] = None) -> Tuple[bool, str]:
    """校验 JWT 签名. 校验通过返回 (True, msg); 失败返回 (False, reason)."""
    try:
        h_b64, p_b64, s_b64 = split_token(token)
    except JWTCodecError as exc:
        return False, str(exc)

    header_raw = decode_segment(h_b64)
    try:
        header_obj = json.loads(header_raw)
    except Exception:
        return False, "Header 解析失败"
    token_alg = header_obj.get("alg", "")

    if token_alg == "none":
        return False, "Token alg=none, 未签名"

    if alg in HMAC_ALGS:
        secret_bytes = encode_secret(secret, secret_mode)
        expected = _sign_hmac(h_b64, p_b64, secret_bytes, alg)
        return (hmac.compare_digest(expected, s_b64), "签名匹配" if expected == s_b64 else "签名不匹配")

    if alg in RSA_ALGS:
        if not public_key_pem:
            return False, "需要公钥 PEM"
        try:
            pub = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        except Exception as exc:
            return False, f"加载公钥失败: {exc}"
        signing_input = (h_b64 + "." + p_b64).encode("ascii")
        digest = _DIGEST_MAP[alg]
        try:
            pub.verify(_b64url_decode(s_b64), signing_input, padding.PKCS1v15(), digest())
            return True, "RSA 签名有效"
        except Exception:
            return False, "RSA 签名无效"

    if alg in EC_ALGS:
        if not public_key_pem:
            return False, "需要 EC 公钥 PEM"
        try:
            pub = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        except Exception as exc:
            return False, f"加载公钥失败: {exc}"
        signing_input = (h_b64 + "." + p_b64).encode("ascii")
        digest = _DIGEST_MAP[alg]
        try:
            pub.verify(_b64url_decode(s_b64), signing_input, ec.ECDSA(digest()))
            return True, "EC 签名有效"
        except Exception:
            return False, "EC 签名无效"

    return False, f"不支持的算法 {alg}"


# ===========================================================
#                       HMAC 字典匹配 (供爆破使用)
# ===========================================================

def compute_hmac_signature(header_b64: str, payload_b64: str, secret: str,
                           alg: str = "HS256",
                           secret_mode: str = "UTF-8") -> str:
    """与 encode_token 同步, 用于爆破时验证 candidate 密钥."""
    secret_bytes = encode_secret(secret, secret_mode)
    return _sign_hmac(header_b64, payload_b64, secret_bytes, alg)


def parse_public_pem(pem_text: str):
    """加载 PEM 公钥, 供 UI 选择使用."""
    return serialization.load_pem_public_key(pem_text.encode("utf-8"))