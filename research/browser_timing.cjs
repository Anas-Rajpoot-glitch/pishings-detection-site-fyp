const { chromium } = require("playwright");
const fs = require("node:fs");
const path = require("node:path");
const browsers = { Chrome:"C:/Program Files/Google/Chrome/Application/chrome.exe", Edge:"C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe" };
(async()=>{
  const report={setup:"Windows desktop, guest checker, submit to visible result after paint, sequential",browsers:{}};
  for(const [name,executablePath] of Object.entries(browsers)){
    const browser=await chromium.launch({headless:true,executablePath});
    try{
      const page=await browser.newPage({viewport:{width:1440,height:980}});
      await page.goto("http://127.0.0.1:8765/");
      await page.locator("#scan-url").waitFor();
      const rows=[];
      for(let i=0;i<6;i++){
        const address=i%2?"https://example.org/":"https://example.com/";
        await page.locator("#scan-url").fill(address);
        const row=await page.evaluate(async()=>{
          const form=document.querySelector("#scan-form");
          const start=performance.now();
          form.requestSubmit();
          while(performance.now()-start<10000){
            const result=document.querySelector("#scan-feedback .result");
            if(result && !document.querySelector("#scan-form button:disabled")){
              await new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)));
              return {verdict:result.querySelector(".result-title h2").textContent,mode:result.dataset.mode,elapsed_ms:Math.round(performance.now()-start)};
            }
            await new Promise(r=>setTimeout(r,25));
          }
          throw new Error("No visible result after 10 seconds");
        });
        rows.push({address,...row});
        const comparison=page.locator("#scan-feedback .model-comparison");
        if(row.mode==="combined"){
          await comparison.locator("summary").click();
          const names=await comparison.locator("tbody th").allTextContents();
          if(new Set(names).size!==5) throw new Error("Expected five trained model results");
          rows.at(-1).compared_models=names;
        }
        await page.locator("[data-dismiss-result]").click();
      }
      const times=rows.map(r=>r.elapsed_ms).sort((a,b)=>a-b);
      report.browsers[name]={version:browser.version(),rows,median_ms:(times[2]+times[3])/2,p95_ms:times[5],within_3s:rows.filter(r=>r.mode!=="unavailable"&&r.elapsed_ms<=3000).length};
    }finally{await browser.close();}
  }
  fs.writeFileSync(path.join(__dirname,"results/browser-timing.json"),JSON.stringify(report,null,2));
  for(const [name,data] of Object.entries(report.browsers))console.log(name,data.median_ms,data.p95_ms,data.within_3s);
})().catch(e=>{console.error(e);process.exitCode=1});
