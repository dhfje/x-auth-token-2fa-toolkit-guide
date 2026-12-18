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
