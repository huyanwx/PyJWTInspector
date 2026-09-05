"""导出 Burp Intruder 友好的 Payload 文件.

用法:
    python export_burp_payloads.py <原始JWT> [输出文件]

输出: 每行一个攻击 Token (无注释 / 空行), Burp Simple list 可直接加载.
"""

from __future__ import annotations

import os
import sys

import jwt_codec
import vulns


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    token = sys.argv[1].strip()
    out = sys.argv[2] if len(sys.argv) > 2 else "burp_payloads.txt"
    if not token:
        print("[!] 空 Token")
        return 1

    results = vulns.run_all(token)
    with open(out, "w", encoding="utf-8") as fp:
        for r in results:
            if not r.token or r.token.count(".") < 2:
                continue
            fp.write(r.token + "\n")
    print(f"[+] 已写入 {len(results)} 个 payload 到 {out}")
    print(f"    Burp → Intruder → Payloads → Load → {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())