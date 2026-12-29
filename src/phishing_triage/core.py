from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
import re
RISKY={".exe",".scr",".js",".jse",".vbs",".vbe",".bat",".cmd",".com",".ps1",".psm1",".hta",".msi",".iso",".img",".lnk",".jar",".dll",".docm",".xlsm",".pptm"}
URL_RE=re.compile(r"https?://[^\s<>\"']+",re.I)
ADDR_RE=re.compile(r"(?i)^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$")
def redact(value):
 return ADDR_RE.match(value.strip()) and "[redacted-address]" or value
def parse_message(path):
 with open(path,"rb") as f:return BytesParser(policy=policy.default).parse(f)
def analyze(path, redact_addresses=True):
 msg=parse_message(path); findings=[]
 def add(code,severity,detail): findings.append({"code":code,"severity":severity,"detail":detail})
 from_addr=parseaddr(str(msg.get("From",""))); reply=parseaddr(str(msg.get("Reply-To",""))); sender=parseaddr(str(msg.get("Sender","")))
 from_email=from_addr[1].lower(); reply_email=reply[1].lower(); sender_email=sender[1].lower()
 if reply_email and from_email and reply_email.split("@")[-1]!=from_email.split("@")[-1]:add("reply_to_domain_mismatch","medium","Reply-To domain differs from From domain")
 if sender_email and from_email and sender_email.split("@")[-1]!=from_email.split("@")[-1]:add("sender_domain_mismatch","medium","Sender domain differs from From domain")
 auth=str(msg.get("Authentication-Results","")).lower()
 if "spf=fail" in auth or "dkim=fail" in auth or "dmarc=fail" in auth:add("authentication_failure","high","Authentication-Results contains a failure")
 display=from_addr[0].strip(); domain=from_email.split("@")[-1] if "@" in from_email else ""
 if display and domain and domain not in display.lower() and re.search(r"[a-z0-9.-]+\.[a-z]{2,}",display,re.I):add("display_name_domain_mismatch","medium","Display name contains a domain unlike the sender domain")
 urls=set()
 for part in msg.walk():
  if part.get_content_maintype()=="multipart":continue
  filename=part.get_filename()
  if filename and Path(filename).suffix.lower() in RISKY:add("risky_attachment","high",f"Attachment extension: {Path(filename).suffix.lower()}")
  if part.get_content_type()=="text/plain":
   try:text=part.get_content()
   except Exception:text=""
   urls.update(URL_RE.findall(text))
 for _ in sorted(urls):add("external_url","low","Message contains an external HTTP(S) URL; not fetched")
 if redact_addresses:
  for f in findings:f["detail"]=re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}","[redacted-address]",f["detail"])
 sender_report=("[redacted-address]" if redact_addresses and from_email else from_email or "(not present)")
 return {"subject":str(msg.get("Subject","")),"from":sender_report,"findings":findings,"safety":"offline analysis; URLs were not fetched and attachments were not opened or executed"}
