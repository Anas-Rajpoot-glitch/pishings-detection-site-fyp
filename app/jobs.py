"""A candidate is evaluated in its own process; only an administrator can activate it."""
import json
import os
import subprocess
import sys
from app.storage import ROOT,database,database_url,release_dir,stamp

def run(identifier):
    with database() as db:
        import time
        if not db.execute("UPDATE jobs SET status='running',detail='Training and validating classifiers',started=? WHERE id=? AND status='queued'",(time.time(),identifier)).rowcount:
            return
        if database_url():
            rows=db.execute("SELECT features,group_name,status,review_time,url_hash FROM reviewed_training_inputs ORDER BY id").fetchall()
        else:
            rows=db.execute("SELECT features,group_name,status,review_time,url_hash FROM reports WHERE status IN ('legitimate','phishing') ORDER BY id").fetchall()
    output=release_dir(identifier)
    output.parent.mkdir(parents=True,exist_ok=True)
    reviewed=output.parent/(identifier+"-labels.json")
    try:
        reviewed.write_text(json.dumps([{"url_features":json.loads(r[0]),"group":r[1],"label":int(r[2]=="phishing"),"observed_at":r[3],"record_id":r[4]} for r in rows]),encoding="utf-8")
        result=subprocess.run([sys.executable,"-m","ml.train","--output",str(output),"--reviewed",str(reviewed)],
            cwd=ROOT,env={**os.environ,"KERAS_BACKEND":"jax"},capture_output=True,text=True,encoding="utf-8",errors="replace",timeout=7000)
        if result.returncode:
            raise RuntimeError((result.stderr or result.stdout).strip().splitlines()[-1][:400])
        from ml.engine import load_release
        load_release(output)
        metrics=(output/"metrics.json").read_text(encoding="utf-8");json.loads(metrics)
        with database() as db:
            db.execute("INSERT INTO releases VALUES(?,?, 'candidate',?,0)",(identifier,stamp(),metrics))
            from app.release_files import persist
            persist(db,identifier,output)
            db.execute("UPDATE jobs SET status='succeeded',detail='Candidate evaluated and ready for approval' WHERE id=?",(identifier,))
    except Exception as exc:
        with database() as db:
            db.execute("UPDATE jobs SET status='failed',detail=? WHERE id=?",(str(exc)[:450],identifier))

if __name__=="__main__":
    run(sys.argv[1])
