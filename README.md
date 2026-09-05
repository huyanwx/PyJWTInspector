<!-- 这是一张图片，ocr 内容为： -->
![](https://img.shields.io/badge/Python-3.8%2B-blue)<!-- 这是一张图片，ocr 内容为： -->
![](https://img.shields.io/badge/GUI-PyQt6-green)<!-- 这是一张图片，ocr 内容为： -->
![](https://img.shields.io/badge/License-For%20Educational%20Use-red)

> 图形化 JWT 漏洞利用工具, 覆盖常见 JWT 漏洞验证向量.
>
> 解码 / 编码 / 签名校验 / 漏洞一键生成 / 字典爆破 / Payload 导出, 一站式完成.
>

## ✨ 功能概览
<!-- 这是一张图片，ocr 内容为：PYJWTINSPECTOR-JWT安全检测工具 TOKEN/漏洞输出 操作/漏洞 HEADER/PAYLOAD/SECRET 算法: TOKEN: HEADER: HS256 粘贴JWT... {"ALG":"HS256","TYP";"JWT"} 三>解码 <编码 校验 一键生成(无需输入): ALGNONE(CVE-2015-9235) 复制到输入1 复制输出 清空输出 PAYLOAD: 未验证签名(NOVERIFY) 漏洞输出(点击任一行复制TOKEN): {"SUB":"1234","ROLE";"USER"} 只改PAYLOAD(无密钥) 类型/漏洞 生成的 TOKEN 备注 ALGNONE+自定义组合 JWKS(CVE-2018-0114) X5C/X5T注入 PSYCHIC SIG(CVE-2022-21449) 空签名(CVE-2020-28042) KID注入(SQLI/路径/命令) VERIFY: CLAIM 滥用(EXP/NBF/IAT) 签名值/校验结果 HEADER 提示 一键全检测 手动攻击(需输入): SECRET(密钥/公钥): RS->HS混淆(需公钥) HMAC 密钥|PEM公钥文本 JWKS.JSON的JWK JWK JWKS.JSON I PEM文件路径 共模攻击(需2个TOKEN) JKU注入(需托管URL) 编码: 导入PEM文件 UTF-8 字典爆破 破解 字典: 生成 刷新 停止 编码: ALL 复制日志 就绪 -->
![](https://cdn.nlark.com/yuque/0/2026/png/35420583/1788631518477-62096944-af70-49d4-8c39-fcc47e1f02ce.png)

<!-- 这是一张图片，ocr 内容为：PYJWTINSPECTOR-JWT安全检测工具 TOKEN/漏洞输出 操作/漏洞 HEADER/PAYLOAD/SECRET TOKEN: 算法: HEADER: ZG1PBIISIMLHDCI6MT CWMTM3NTE3NYWIZXHWIJOXNZAXMZGYM HS256 ZC3LCJUYMYIOJE3MDEZNZUXNZCSTNN1YII6INVZZXIILCJQDG "ALG": "HS256", 编码 校验 >解码 KIOIJHMDE3MD NWUXMJIHMGY1YZMXMSJ TORMN "TYP": "JWT" 输入内容 9.VJQA5VYVGU. LAQP 2UMAP-NRYOP39BG 一键2(无点 点击解码 ALGNONE(CVT-2015-9235) 注意的山 复制到输入1 复制输出 PAYLOAD: 复制所有输出,直接放进BURP爆破模块即可 夫验证签名(NOVERIFY) 漏洞输出(点击任 支制 "EXP": 1701382377, 只改PAYLOAD(无密钥) 备注 类型/漏洞 生成的TOKEN "IAT"; 1701375177, ALGNONE+自定义组合 "ISS"; "ADMIN", KID 命令注入... KID$(ID). EYJHBGCIOIJIUZI1N... "JTI": "A01707F44F7DF8B5CBE5E129A0F5C311", JWKS(CVE-2018-0114) KID 命令注入... KID-;CAT /E... EYJHBGCIOIJIUZI1N... "NBF": 1701375177, SUB? USER X5C/X5T注入 KID 命令注入... KIDPOWERS... EYJHBGCIOIJIUZI1N... 将USER改成需要的角色,如ADMIN KID 空字符串 KID-, ,EXP-原... EYJHBGCIOIJIUZI1N... PSYCHIC SIG(CVE-2022-21449) KID全0 KID-0 EYJHBGCIOIJIUZI1N... EXP- 空签名(CVE-2020-28042) KID NULL KID-NULL EYJHBGCIOIJIUZI1N... KID注入(SQLI/路径/命令) EXP-永久(20... PAYLOAD KEY... EYJHBGCIOIJIUZIIN... VERIFY: CLAIM滥用(EXP/NBF/IAT) EXP未来100... EYJHBGCIOIJIUZI1N... KEY PAYLOA VJQA5VYV9URUQIAQPSDXL SWGFK5N2UMAP-NRYOP39BG HEADER 提示 EXP 已过期 EYJHBGCIOIJIUZI1N... PAYLOA EY-.. 直接一键全检测 NBF-过去(19... 一键全检测 KEYM.. EYJHBGCIOIJIUZI1N... PAYLOA NBF-未来10... EYJHBGCIO131UZI1N... KEY... 手动攻击(需输入): PAYLOA SECRET(密钥/公钥): IAT未来(伪... PAYLOAD_KEY... EYJHBGCIOIJIUZI1N... RS->HS混淆(需公钥) HMAC密钥PEM公钥文本 JWKS.JSON 的 JWK JSON | PEM 文件路径 删除EXP PAYLOAD KEY... EYJHBGCIOIJIUZI1N... 共模攻击(需2个TOKEN) 删除NBF PAYLOAD KEY... EYJHBGCIOIJIUZI1N.. IKU注入(需托管URL) 删除 IAT PAYLOAD_KEY... EYJHBGCIOIJIUZI1N... 导入PEM文件 编码:UTF-8 删除 EXP+NBF... PAYLOAD.KEY... EYJHBGCIOIJIUZI1N... 字典爆破 破解 字典: 生成 刷新 停止 编码:ALL 复制日志 已复制第27行TOKEN(LEN(LEN277) -->
![](https://cdn.nlark.com/yuque/0/2026/png/35420583/1788631780045-b2ae5034-c56c-4044-8705-65574fbc0167.png)

+ **解码 / 编码 / 签名校验**: 自动拆分 Header / Payload / Signature, 美化 JSON 输出.
+ **多算法**: HS256 / HS384 / HS512 / RS256 / RS384 / RS512 / ES256 / ES384 / ES512 / `none`.
+ **多密钥编码**: UTF-8 / Base64 / Hex / MD5 / 16-MD5 / ALL (ALL 一次性试 5 种).
+ **漏洞验证 (一键生成可粘贴的 Token)**:

> **重要**: 所有漏洞按钮生成的 Token 都以**右侧 Header / Payload 编辑器当前内容**为准.  
工作流: 粘贴 Token → 点 `=> 解码` → 在右侧修改 (如把 `sub` 改成 `admin`) → 点漏洞按钮.  
编辑器为空时才回退解析输入框里的原 Token. 你改什么就生成什么.
>
> **自签名攻击自动续期**: jwk / jku / x5c / x5t / kid / Psychic / RS→HS 这类"用攻击者  
自己密钥重签"的向量, 若原 `exp` 已过期会自动续期为 1 小时后 (备注列会注明),  
否则服务端会因 `Signature has expired` 拒掉. 纯篡改类 (NoVerify / alg=none / Claim)  
不动 `exp`, 方便你手动控制.
>

**自动攻击组 (改完右边的信息后一键利用)**:

    - **CVE-2015-9235** `alg=none` 绕过 (none / None / NoNe / NONE 四种)
    - **未验证签名攻击** (NoVerify)
    - **只改 Payload (无密钥)**: 仅替换中间段, 签名保持原样
    - **alg=none + 自定义 Payload + 空签名** 一键组合 (原样使用编辑器内容, 不注入默认字段)
    - **CVE-2018-0114** JWKS 公钥注入 (实时生成 RSA 密钥对, 保留原 header)
    - **CVE-2020-28042** 空签名
    - **CVE-2022-21449** Psychic Signatures (ES256/384/512 全 0 签名)
    - **kid 注入**: SQL 注入 / 路径遍历 (`/etc/passwd`、`/dev/null`、`C:\Windows\win.ini`) / 命令注入
    - **Claim 滥用**: 长期 / 已过期 / 未来 nbf / 删除 exp|nbf
    - **Header 非标准字段提示**: 检测 KID / JKU / JWK 等潜在注入点
    - **一键全检测**: 一次性跑所有免输入生成器, 适合 Intruder 批量重放

**手动攻击组 (需输入 / 密钥)**:

    - **RS->HS 混淆 (需公钥)**: Secret 框支持直接粘贴 JWK JSON 自动转 PEM; 也支持 PEM 文本 / 文件路径.
    - **共模攻击 (需 2 个 token)**: RSA 共模攻击, 从同一私钥签发的两个 RS256 token 恢复公钥并自动填入  
Secret, 再点 RS->HS 完成攻击.
    - **jku 注入 (需托管 URL)**: 输入自己的公网服务器地址，一键生成payload + 自动产出要托管的命令 (自动复制到剪贴板)，将命令放到自己的服务器运行一下，直接使用工具中生成的payload就可以了。（需要服务器的话可以参考下我总结的最新活动）

**字典离线爆破**:

    - 多线程 (基于 ThreadPoolExecutor)
    - 支持超大字典流式处理
    - 内置弱口令字典 + 可加载自定义字典
    - 找到密钥后自动填入 Secret 框

**Fuzz 文件支持**:

    - 可生成 Intruder 风格的 Payload 文件
    - 每个攻击向量都打上 CVE / 注释

**PEM 支持**: 直接拖入公钥/私钥文件, 在 RS256 校验与 RS→HS 混淆中自动识别.

## 🚀 下载运行
下载地址：[**https://www.haotaoyun.com/download**](https://www.haotaoyun.com/download)

运行方法：只支持windows，

> Windows 直接双击 `PyJWTInspector.exe` 启动。也可以下载源码，运行PyJWTInspector.pyw。  
相同目录下放password文件夹，会默认加载这个文件夹里面的字典（直接下拉选择）。
>

<!-- 这是一张图片，ocr 内容为：名称 PASSWORD PYJWTINSPECTOR.EXE -->
![](https://cdn.nlark.com/yuque/0/2026/png/35420583/1788631451427-c656c683-6a5a-466b-8de2-cdd3e3db1525.png)

<!-- 这是一张图片，ocr 内容为：字典爆破 字典: 生成 刷新 (内置弱口令) 编码:PASSWORD-大.TXT 就绪 -->
![](https://cdn.nlark.com/yuque/0/2026/png/35420583/1788631474466-b66e5586-3cd5-450a-8804-61f7ac6c6010.png)

## 🎁优惠服务器vps收集
**jku 注入攻击方法需要自己的vps服务器，可以参考下这些活动： **[**https://www.haotaoyun.com/new**](https://www.haotaoyun.com/new)

<!-- 这是一张图片，ocr 内容为：学生专享 2核2G 免费半年 阿里云 40GSSD1不限 (领1728券) 首单特惠 4核8G 多种任选 免费三个月 4核16G 2核2G 38/年(需抢购) 1399/年 2核2G 2核4G 379/年 68/年 1159/年 阿里云 多种任选1不限 80G 55D1不限 100GS5D1不限 50GSSD1不限 40GSSD1不限 40GSSD1不限 (领1728券) 2核2G5M 4核16G12M 2核4G6M 4核8G10M 188元/年 2核4G5M 79元/年 630元/年 4核8G10M 4核4G3M 1024元/年 396元/3年 528元/3年 2268元/3年 腾讯云 120G SSD1500G/月 60G SSD1 500G/月 180G SSD12000G/月 50G SSD|400G/月 120G SSD11500G/月 40G SSD 300G/月 70G SSD 600G/月 (领1910券) 企业专享 多种任选 免费三个月 199/年 2核4G 阿里云 多种任选|不限 80GSSD1不限 (领1728势) 2488元/3年 4核8G12M 690元/年 1500元/年 4核16G14M 975元/年 4核16G14M 8核16G18M 8核16G18M 4核8G12M 5400元/3年 3510元/3年 腾讯云 270G SSDI3500G/月 180G SSD12000G/月 220G SSD|2500G/月 180G 55D12000G/月 270G SSD13500G/月 220G 55D12500G/月 (领1910券) 香港/海外 408/年 2核1G 阿里云 30GSSD1不限 (领1728券) 630元/年 2核4G12M 4核8G16M 302元/年 2核8G14M 235元/年 1260元/年 2核2G10M 腾讯云 160G SSD|800G/月 806 55D1200G/月 120G 55D1400G/月 50G SSD|100G/月 (领1910券) 新老同享 2核2G 99/年 4核8G 2核4G 1282/年 5982/5年 阿里云 40G SSDI不限 80GSSDI不限 80G SSD1不限 (领1728券) 374.4元/年 624元/年 2核2G4M 2核4G6M 4核8G12M1794元/年 腾讯云 90G SSD1800G/月 50G SSD1300G/月 180G SSD|2000G/月 (领1910券) -->
![](https://cdn.nlark.com/yuque/0/2026/png/35420583/1788632090840-843156a2-8313-4e6c-93f6-5db33e5e67b1.png)

## 📁 项目结构
```plain
PyJWTInspector/
├── PyJWTInspector.pyw   # PyQt6 GUI 主程序
├── jwt_codec.py         # JWT 编解码与签名校验核心库
├── cracker.py           # 字典爆破模块
├── vulns.py             # 漏洞 Payload 生成器 (全部以右侧编辑器内容为准)
├── vulns_optimized.py   # 共模攻击 gmpy2 加速版本
├── export_burp_payloads.py  # 命令行工具：导出 Burp Intruder Payload
├── password/            # 字典文件目录 (内置 1 份, 可自行添加)
│   └── password-大.txt
├── requirements.txt     # Python 依赖
└── README.md
```

## ⚖️ 免责声明
本工具仅供 **授权渗透测试 / CTF / 学习研究** 使用, 请勿用于非法用途.

使用本工具即代表您已阅读并同意：

+ 仅在您拥有明确授权的系统上使用此工具
+ 对任何未授权使用导致的后果承担全部责任
+ 工具作者不对任何滥用行为负责

