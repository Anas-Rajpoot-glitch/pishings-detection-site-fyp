async function refresh(){
 const [tab]=await chrome.tabs.query({active:true,lastFocusedWindow:true});
 const stored=(await chrome.storage.session.get("tab-"+tab.id))["tab-"+tab.id]||{};
 const state=stored.status;
 document.querySelector(".result").dataset.state=String(state || "idle").toLowerCase();
 document.querySelector("#status").textContent=state==="Inconclusive"?"Inconclusive":stored.knownUrl?"Reported phishing":stored.addressOnly?(state==="Phishing"?"Suspicious address":"No URL warning"):state==="checking"?"Checking this page…":state && state!=="idle"?state:"No scan for this page";
 document.querySelector("#detail").textContent=[stored.host, stored.addressOnly?"Address only":null, stored.pageNote || stored.reasons?.[0]].filter(Boolean).join(" · ");
 document.querySelector("#enabled").checked=(await chrome.storage.local.get("enabled")).enabled||false;
}
document.querySelector("#scan").onclick=async e=>{e.target.disabled=true;try{await chrome.runtime.sendMessage({type:"check"});await refresh();}finally{e.target.disabled=false;}};
document.querySelector("#enabled").onchange=async e=>{await chrome.storage.local.set({enabled:e.target.checked});if(e.target.checked) await chrome.runtime.sendMessage({type:"check"});await refresh();};
document.querySelector("#open").onclick=async()=>chrome.tabs.create({url:(await chrome.storage.local.get("api")).api||"http://127.0.0.1:8765"});
document.querySelector("#settings").onclick=()=>chrome.runtime.openOptionsPage();
chrome.storage.onChanged.addListener(refresh);
refresh();
