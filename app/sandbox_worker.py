"""Train offline in a Vercel Sandbox and notify the API when outputs are ready."""
import json
import os
import subprocess
import time
from urllib.request import Request, urlopen


def main():
    callback = os.environ.pop("JOB_CALLBACK")
    receipt = os.environ.pop("JOB_RECEIPT")
    python = "/tmp/trainer/bin/python"
    success = False
    try:
        subprocess.run(["uv","venv","/tmp/trainer","--python","3.13"],check=True)
        subprocess.run(["uv","pip","install","--python",python,"-r","requirements-training.txt"],check=True)
        subprocess.run([python,"-m","ml.train","--output","/tmp/linksentry-candidate","--reviewed","/tmp/reviews.json"],check=True)
        success = True
    finally:
        request = Request(callback,data=json.dumps({"success":success}).encode(),method="POST",
                          headers={"Authorization":"Bearer "+receipt,"Content-Type":"application/json",
                                   "X-Requested-With":"LinkSentry"})
        for retry in range(4):
            try:
                with urlopen(request,timeout=58):
                    return
            except OSError:
                if retry == 3:
                    raise
                time.sleep(2**retry)


if __name__ == "__main__":
    main()
