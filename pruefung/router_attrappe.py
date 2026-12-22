# Nachgebauter NR7101 zum Testen: router_attrappe.py alt|neu PORT
import sys,json,base64,os,ssl,time,threading,subprocess
from http.server import *
from cryptography.hazmat.primitives.asymmetric import rsa,padding as rp
from cryptography.hazmat.primitives import serialization as S,padding
from cryptography.hazmat.primitives.ciphers import *
from cryptography.hazmat.primitives.ciphers import algorithms,modes
neu=sys.argv[1]=="neu"; port=int(sys.argv[2])
K=rsa.generate_private_key(65537,2048);PEM=K.public_key().public_bytes(S.Encoding.PEM,S.PublicFormat.SubjectPublicKeyInfo).decode()
aes=[None]
class H(BaseHTTPRequestHandler):
  def out(s,c,d,ck=None,enc=False):
    if enc and neu:
      iv=os.urandom(32);p=padding.PKCS7(128).padder();x=p.update(json.dumps(d).encode())+p.finalize()
      e=Cipher(algorithms.AES(aes[0]),modes.CBC(iv[:16])).encryptor()
      d={"content":base64.b64encode(e.update(x)+e.finalize()).decode(),"iv":base64.b64encode(iv).decode()}
    b=json.dumps(d).encode();s.send_response(c)
    if ck:s.send_header("Set-Cookie",ck)
    s.send_header("Content-Length",str(len(b)));s.end_headers();s.wfile.write(b)
  def do_GET(s):
    if s.path=="/GetInfoNoLogin" and neu:return s.out(200,{},"Session=abc; path=/; HttpOnly")
    if s.path=="/getRSAPublickKey" and neu:return s.out(200,{"RSAPublicKey":PEM})
    if "UserLogout" in s.path:return s.out(200,{})
    s.out(404,{})
  def do_POST(s):
    b=s.rfile.read(int(s.headers.get("Content-Length") or 0))
    if s.path=="/UserLogin":
      d=json.loads(b)
      if neu:
        if "Session=abc" not in s.headers.get("Cookie",""):return s.out(500,{})
        aes[0]=base64.b64decode(K.decrypt(base64.b64decode(d["key"]),rp.PKCS1v15()))
        c=Cipher(algorithms.AES(aes[0]),modes.CBC(base64.b64decode(d["iv"])[:16])).decryptor()
        x=c.update(base64.b64decode(d["content"]))+c.finalize();u=padding.PKCS7(128).unpadder();d=json.loads(u.update(x)+u.finalize())
      if base64.b64decode(d["Input_Passwd"]).decode()!="test-passwort":return s.out(401,{"result":"bad"})
      return s.out(200,{"result":"ZCFG_SUCCESS","sessionkey":4711},"Session=xyz; path=/",True)
    if s.path.startswith("/cgi-bin/Reboot"):
      ok=(s.headers.get("CSRFToken")=="4711") if neu else s.path.endswith("sessionkey=4711")
      if not ok or "Session=xyz" not in s.headers.get("Cookie",""):return s.out(403,{})
      print("REBOOT",flush=True);s.out(200,{"result":"ZCFG_SUCCESS"},enc=True)
      threading.Timer(3,lambda:os._exit(0)).start()
  def log_message(s,*a):pass
subprocess.run("test -f c.pem||openssl req -x509 -newkey rsa:2048 -nodes -keyout c.pem -out c2.pem -subj /CN=z 2>/dev/null && cat c2.pem>>c.pem",shell=True)
v=ThreadingHTTPServer(("127.0.0.1",port),H);c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);c.load_cert_chain("c.pem");v.socket=c.wrap_socket(v.socket,server_side=True);v.serve_forever()
