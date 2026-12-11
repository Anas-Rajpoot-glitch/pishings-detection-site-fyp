"""Provision a local administrator or activate a packaged detection model."""
import argparse
import getpass
import re
from app.storage import initialize, database, password_hash, release_dir, stamp

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    commands=parser.add_subparsers(dest="action",required=True)
    commands.add_parser("admin",help="Create an administrator")
    activate=commands.add_parser("activate-bundled",help="Select a verified packaged release")
    activate.add_argument("release",choices=["initial","enhanced"])
    args=parser.parse_args()
    initialize()
    if args.action=="activate-bundled":
        from ml.engine import load_release
        load_release(release_dir(args.release))
        with database() as db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM releases WHERE id=?",(args.release,)).fetchone():
                raise SystemExit("The packaged release has no evaluation record.")
            db.execute("UPDATE releases SET active=0 WHERE active=1")
            db.execute("UPDATE releases SET active=1,status='approved' WHERE id=?",(args.release,))
            db.execute("INSERT INTO activations(release_id,actor,created_at) VALUES(?,NULL,?)",(args.release,stamp()))
        print(f"Active release: {args.release}")
        return
    email=input("Administrator email: ").strip().lower()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",email):
        raise SystemExit("Enter a valid email address.")
    name=input("Display name: ").strip()
    password=getpass.getpass("Choose a password (at least 8 characters): ")
    if not name or len(name)>80 or not 8<=len(password)<=128 or password!=getpass.getpass("Repeat password: "):
        raise SystemExit("Check the name and both passwords.")
    with database() as db:
        existing=db.execute("SELECT id FROM users WHERE email=?",(email,)).fetchone()
        if existing:
            if input("Promote this account and replace its password? [y/N] ").lower()!="y":
                raise SystemExit("No changes made.")
            db.execute("UPDATE users SET name=?,password=?,role='admin' WHERE id=?",(name,password_hash(password),existing[0]))
            db.execute("DELETE FROM sessions WHERE user_id=?",(existing[0],))
        else:
            db.execute("INSERT INTO users(name,email,password,role) VALUES(?,?,?,'admin')",(name,email,password_hash(password)))
    print("Administrator saved. Open the checker and sign in.")

if __name__=="__main__":
    main()
