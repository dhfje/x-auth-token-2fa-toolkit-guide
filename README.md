# Twitter / X Auth Token, CT0 & 2FA (TOTP) Login Engineering Guide

> A practical, security-first technical reference for managing Twitter / X browser sessions (`auth_token` + `ct0`), RFC 6238 TOTP 2FA verification, and bulk credential formatting for isolated browser profiles (AdsPower / Playwright / Chrome).

**Languages**: English | 简体中文

---

## 1. Understanding X Session Cookies (`auth_token` & `ct0`)

When testing or automating web sessions in isolated browser profiles, direct password + 2FA logins from new IPs frequently trigger unnecessary security challenges. Understanding the two core session cookies avoids repeated lockouts:

| Cookie Name | Purpose | Format | Notes |
|---|---|---|---|
| `auth_token` | Primary authenticated session identifier | 40-char lowercase hex | `HttpOnly`, `Secure`, `Domain=.x.com` |
| `ct0` | CSRF protection token paired with requests | 32–160 char hex | Must match `x-csrf-token` header on API calls |

### Converting Raw `auth_token` to Browser JSON Cookie Format

Standard isolated browsers (AdsPower, BitBrowser, Dolphin) expect a JSON cookie array rather than a raw string:

```json
[
  {
    "domain": ".x.com",
    "expirationDate": 1893456000,
    "hostOnly": false,
    "httpOnly": true,
    "name": "auth_token",
    "path": "/",
    "sameSite": "no_restriction",
    "secure": true,
    "value": "YOUR_40_CHAR_HEX_TOKEN"
  }
]
```

> **Free Browser-Local Converters (Zero Server Upload)**:
> - Cookie / Auth Token JSON Converter: https://goodhao.cc/en/tools/cookie (中文版：https://goodhao.cc/tools/cookie)
> - Pure Local TOTP 2FA Code Generator: https://goodhao.cc/en/tools/2fa (中文版：https://goodhao.cc/tools/2fa)
> - Bulk `user:pass:email:2fa:token` to CSV / AdsPower Parser: https://goodhao.cc/en/tools/account-parser

---

## 2. Minimal Python RFC 6238 TOTP (2FA) Generator

If you prefer running TOTP generation in Python without external dependencies (also included as `totp_cli.py` in this repo):

```python
import base64, hashlib, hmac, struct, time

def totp(secret: str, interval: int = 30, digits: int = 6) -> str:
    clean = secret.strip().replace(" ", "").upper()
    pad = "=" * ((8 - len(clean) % 8) % 8)
    key = base64.b32decode(clean + pad)
    counter = struct.pack(">Q", int(time.time()) // interval)
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)

if __name__ == "__main__":
    print(totp("JBSWY3DPEHPK3PXP"))
```

---

## 3. Environment Isolation Checklist (Avoiding False-Positive Locks)

1. **One Profile, One Clean Residential IP**: Never import multiple `auth_token` sessions over a shared datacenter proxy IP.
2. **Preserve Cookie Domain**: Always target `.x.com` (and mirror `.twitter.com` only when legacy redirects are involved).
3. **48-Hour Warmup Window**: Avoid changing password, email, handle, and avatar simultaneously on first login.
4. **Keep Credentials Local**: Never paste private 2FA secrets or session cookies into server-side converters that transmit data over the network.

---

## 4. 中文简明参考（Twitter / X `auth_token` 与 2FA 规范）

- **Cookie 直登优势**：在指纹浏览器中通过 JSON 格式导入 `auth_token` + `ct0`，可大幅减少异地首次输入密码触发的风控验证。
- **常见卡密字段拆分**：标准格式通常为 `用户名:密码:邮箱:邮箱密码:2FA密钥:auth_token:ct0`，可使用纯浏览器本地运行的 [卡密批量解析与 CSV 导出工具](https://goodhao.cc/tools/account-parser) 按列一键提取 2FA 密钥或 Token（全程本地运算、绝不上传）。
- **延伸参考**：
  - [Twitter Auth Token / CT0 Technical Specs (EN)](https://goodhao.cc/en/twitter-token-accounts)
  - [Twitter / X 年份老号与 Token 规格对照（中文）](https://goodhao.cc/twitter-aged-accounts)

## License

MIT License
