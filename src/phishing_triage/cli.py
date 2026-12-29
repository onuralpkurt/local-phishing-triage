import argparse,json,sys
from .core import analyze
def main():
 p=argparse.ArgumentParser(prog="phishing-triage",description="Offline .eml analysis; never fetches URLs or executes attachments")
 p.add_argument("message");p.add_argument("--show-addresses",action="store_true",help="disable default address redaction; report may contain personal data")
 a=p.parse_args()
 try: print(json.dumps(analyze(a.message,not a.show_addresses),indent=2));return 0
 except OSError as e:print(f"error: {e}",file=sys.stderr);return 2
if __name__=="__main__":raise SystemExit(main())
