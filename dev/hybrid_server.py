import json, base64, binascii
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as sympad
priv = serialization.load_pem_private_key(open("/tmp/keys/gk-pkcs8.pem","rb").read(), None)
def dec(s, enc):
    if enc == "HEX": return binascii.unhexlify(s)
    if enc == "BASE64URL": return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    return base64.b64decode(s)
def unwrap(b, wrap):
    if wrap == "RSA1_5": return priv.decrypt(b, padding.PKCS1v15())
    h = hashes.SHA256() if wrap == "RSA-OAEP-256" else hashes.SHA1()
    return priv.decrypt(b, padding.OAEP(mgf=padding.MGF1(h), algorithm=h, label=None))
ok = 0; cases = json.load(open("/tmp/keys/hybrid-cases.json"))
for c in cases:
    key = unwrap(dec(c["k"], c["enc"]), c["wrap"])
    iv = unwrap(dec(c["iv"], c["enc"]), c["wrap"]) if c["encIv"] else dec(c["iv"], c["enc"])
    ct = dec(c["ct"], c["enc"])
    if "GCM" in c["cipher"]: pt = AESGCM(key).decrypt(iv, ct, None)
    elif "CBC" in c["cipher"]:
        d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor(); x = d.update(ct) + d.finalize()
        u = sympad.PKCS7(128).unpadder(); pt = u.update(x) + u.finalize()
    else:
        d = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor(); pt = d.update(ct) + d.finalize()
    if json.loads(pt.decode()) ["cuenta"] == "2200123456": ok += 1
print(f"Servidor Python descifró {ok}/{len(cases)} mensajes generados por la extensión")
