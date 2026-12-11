"""Measure real HTTP round trips for benign public pages on the running checker."""
import argparse, concurrent.futures, json, platform, statistics, time
from pathlib import Path
from urllib.request import Request, urlopen

URLS=("https://example.com/","https://example.org/")
def attempt(i,server):
    started=time.perf_counter()
    try:
        body=json.dumps({"url":URLS[i%len(URLS)]}).encode()
        request=Request(server+"/api/scans",data=body,headers={"Content-Type":"application/json","X-Requested-With":"LinkSentry"})
        with urlopen(request,timeout=12) as response: result=json.load(response)
        status=result["status"]
    except Exception as exc:
        status=type(exc).__name__
    return {"address":URLS[i%len(URLS)],"status":status,"elapsed_ms":round((time.perf_counter()-started)*1000)}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--server",default="http://127.0.0.1:8765");p.add_argument("--count",type=int,default=12);args=p.parse_args()
    output={"platform":platform.platform(),"processor":platform.processor(),"test":"HTTP client to API response, including live public retrieval; browser paint excluded","runs":[]}
    for concurrency in (1,4):
        with concurrent.futures.ThreadPoolExecutor(concurrency) as pool: rows=list(pool.map(lambda i: attempt(i,args.server),range(args.count)))
        times=sorted(r["elapsed_ms"] for r in rows)
        output["runs"].append({"concurrency":concurrency,"attempts":len(rows),"completed":sum(r["status"]=="complete" for r in rows),
          "within_3s":sum(r["status"]=="complete" and r["elapsed_ms"]<=3000 for r in rows),"median_ms":statistics.median(times),
          "p95_ms":times[(95*len(times)+99)//100-1],"details":rows})
    (Path(__file__).parent/"results"/"timing.json").write_text(json.dumps(output,indent=2))
    for row in output["runs"]: print({k:v for k,v in row.items() if k!="details"})
