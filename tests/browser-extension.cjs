/* Run with Playwright installed. Test-only HTTP server supplies deterministic verdicts. */
const {chromium}=require("playwright"), http=require("node:http"), path=require("node:path"), assert=require("node:assert/strict");
const browsers={"Chrome for Testing":process.env.CHROME_TEST_BINARY || chromium.executablePath(),Edge:"C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"};
const ext=path.resolve(__dirname,"../extension");
async function check(name,executablePath,api){
  const ctx=await chromium.launchPersistentContext("",{executablePath,headless:true,ignoreDefaultArgs:["--disable-extensions"],
    args:["--enable-unsafe-extension-debugging","--disable-extensions-except="+ext,"--load-extension="+ext]});
  try{
    const tab=ctx.pages()[0]||await ctx.newPage();
    const cdp=await ctx.newCDPSession(tab);
    let worker=ctx.serviceWorkers().find(w=>w.url().startsWith("chrome-extension:"));
    if(!worker){
      const pending=ctx.waitForEvent("serviceworker",{timeout:12000}).catch(()=>null);
      await cdp.send("Extensions.loadUnpacked",{path:ext}).catch(()=>{});
      worker=await pending||ctx.serviceWorkers()[0];
    }
    assert(worker,"Browser did not load the unpacked extension");
    await worker.evaluate(async origin=>{await chrome.storage.local.set({enabled:true,api:origin});},api);
    await ctx.route("https://fixture.example.org/**",r=>r.fulfill({contentType:"text/html",body:"<title>Controlled page</title><p>Browser verification</p>"}));
    await tab.goto("https://fixture.example.org/alert");
    await tab.waitForURL("chrome-extension://*/warning.html",{timeout:12000});
    await tab.getByText(/Page content could not be checked/).waitFor();
    await tab.getByRole("button",{name:"Return to safety"}).click();
    await tab.waitForURL(api+"/");
    await tab.goto("https://fixture.example.org/limited");
    await tab.waitForFunction(()=>document.readyState==="complete");
    await require("node:timers/promises").setTimeout(800);
    const limited=await worker.evaluate(()=>chrome.storage.session.get(null));
    assert(Object.values(limited).some(v=>v.addressOnly && v.status==="Inconclusive"));
    await tab.goto("https://fixture.example.org/listed");
    await tab.waitForURL("chrome-extension://*/warning.html",{timeout:12000});
    await tab.getByText(/matches a historical phishing report/).waitFor();
    await tab.goto("https://fixture.example.org/incomplete");
    await tab.waitForTimeout(800);
    const values=await worker.evaluate(()=>chrome.storage.session.get(null));
    assert(Object.values(values).some(v=>v.status==="Unable to assess"));
    console.log(name,"passed automatic scan, warning, return to safety and incomplete outcome",ctx.browser().version());
  }finally{await ctx.close();}
}
(async()=>{
  const server=http.createServer(async(req,res)=>{
    res.setHeader("Access-Control-Allow-Origin","*");res.setHeader("Access-Control-Allow-Headers","*");
    if(req.method==="OPTIONS"){res.writeHead(204);return res.end();}
    if(req.method==="POST"){let body="";for await(const part of req)body+=part;
      const url=JSON.parse(body).url;
      const classified=!url.endsWith("/incomplete");
      const listed=url.endsWith("/listed");
      const flagged=listed || url.endsWith("/alert");
      res.setHeader("Content-Type","application/json");return res.end(JSON.stringify({status:classified?"complete":"unable_to_assess",verdict:classified?(flagged?"Phishing":"Inconclusive"):null,analysis_mode:listed?"known_url":classified?"url_only":null,confidence:flagged&&!listed?.9:null,reasons:["Controlled test response."]}));}
    res.end("Local safety destination");
  });
  await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
  try{for(const [name,file] of Object.entries(browsers)){try{await check(name,file,"http://127.0.0.1:"+server.address().port);}catch(e){console.error(name,e.message);process.exitCode=1;}}}finally{server.close();}
})();
