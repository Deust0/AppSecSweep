import base64, json, os
from cryptography.hazmat.primitives import serialization, hashes, hmac
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as sympad
b=lambda s: base64.urlsafe_b64decode(s+"="*(-len(s)%4)); e=lambda x: base64.urlsafe_b64encode(x).rstrip(b"=").decode()
priv=serialization.load_pem_private_key(open("gk-pkcs8.pem","rb").read(),None); pub=priv.public_key()
def oaep(alg): return padding.OAEP(mgf=padding.MGF1(hashes.SHA256() if alg=="RSA-OAEP-256" else hashes.SHA1()), algorithm=hashes.SHA256() if alg=="RSA-OAEP-256" else hashes.SHA1(), label=None)
def dec(tok):
    h,k,iv,ct,tag=tok.split("."); H=json.loads(b(h)); cek=priv.decrypt(b(k),oaep(H["alg"]))
    if H["enc"].endswith("GCM"): return AESGCM(cek).decrypt(b(iv),b(ct)+b(tag),h.encode()).decode()
    mk,ek=cek[:len(cek)//2],cek[len(cek)//2:]; m=hmac.HMAC(mk,hashes.SHA256()); aad=h.encode()
    m.update(aad+b(iv)+b(ct)+(len(aad)*8).to_bytes(8,"big")); assert m.finalize()[:16]==b(tag),"tag"
    d=Cipher(algorithms.AES(ek),modes.CBC(b(iv))).decryptor(); pt=d.update(b(ct))+d.finalize(); u=sympad.PKCS7(128).unpadder(); return (u.update(pt)+u.finalize()).decode()
print("Java->Python RSA-OAEP-256/A256GCM:", dec(open("java1.jwe").read()))
print("Java->Python RSA-OAEP-256/A128CBC-HS256:", dec(open("java2.jwe").read()))
h=e(json.dumps({"alg":"RSA-OAEP-256","enc":"A256GCM","kid":"py"}).encode()); cek=os.urandom(32); iv=os.urandom(12)
out=AESGCM(cek).encrypt(iv,'{"desde":"python","ñ":1}'.encode(),h.encode())
open("py.jwe","w").write(".".join([h,e(pub.encrypt(cek,oaep("RSA-OAEP-256"))),e(iv),e(out[:-16]),e(out[-16:])]))
