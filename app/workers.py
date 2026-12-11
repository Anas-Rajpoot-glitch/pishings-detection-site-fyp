"""Bounded subprocess pool. Each process retrieves one page at a time and is killed on timeout."""
import asyncio
import json
import os
import sys
from app.storage import ROOT
from app.network import InputError

class EvidencePool:
    def __init__(self,size=4):
        self.size=size
        self.ready=asyncio.Queue(size)
        self.background=set()
        self.closed=False

    async def spawn(self):
        env={k:v for k,v in os.environ.items() if k.upper() in {"PATH","SYSTEMROOT","WINDIR","TEMP","TMP","LANG","LC_ALL","PATHEXT","VIRTUAL_ENV"}}
        child=await asyncio.create_subprocess_exec(sys.executable,"-u","-m","app.collector","--worker",cwd=ROOT,env=env,
            stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL)
        try:
            if (await asyncio.wait_for(child.stdout.readline(),15)).strip()!=b"ready":
                raise RuntimeError("Evidence worker could not start.")
            if self.closed:
                await self.stop_child(child)
            else:
                self.ready.put_nowait((child,0))
        except BaseException:
            await self.stop_child(child)
            raise

    async def start(self):
        await asyncio.gather(*(self.spawn() for _ in range(self.size)))

    @staticmethod
    async def stop_child(child):
        if child.returncode is None:
            try: child.kill()
            except ProcessLookupError: pass
        await child.wait()

    def replace(self):
        async def recover():
            while not self.closed:
                try:
                    await self.spawn()
                    return
                except (OSError,RuntimeError,TimeoutError):
                    await asyncio.sleep(1)
        task=asyncio.create_task(recover())
        self.background.add(task)
        task.add_done_callback(self.background.discard)

    async def read(self,url):
        try:
            child,uses=await asyncio.wait_for(self.ready.get(),.12)
        except TimeoutError:
            return None,"The scanner is busy. Please retry."
        reusable=False
        try:
            async with asyncio.timeout(2.65):
                child.stdin.write(json.dumps({"url":url}).encode()+b"\n")
                await child.stdin.drain()
                result=json.loads(await child.stdout.readline())
            reusable=uses<31
            if result.get("ok"):
                return result["fields"],None
            if result.get("invalid"):
                raise InputError(result["reason"])
            return None,result.get("reason","The website supplied insufficient evidence.")
        except InputError:
            raise
        except (TimeoutError,ValueError,OSError):
            return None,"The website did not supply usable evidence within the scan deadline."
        finally:
            if reusable and not self.closed:
                self.ready.put_nowait((child,uses+1))
            else:
                await self.stop_child(child)
                if not self.closed: self.replace()

    async def close(self):
        self.closed=True
        for t in list(self.background): t.cancel()
        await asyncio.gather(*self.background,return_exceptions=True)
        while not self.ready.empty():
            child,_=self.ready.get_nowait()
            await self.stop_child(child)
