const DEFAULT_API = "http://127.0.0.1:8765";
const key = id => "tab-" + id;
const sensitive = /password|token|secret|signature|session|oauth|^code$|credential|api[-_]?key/i;

function eligible(raw, api) {
  try {
    const u = new URL(raw);
    if (!["http:", "https:"].includes(u.protocol) || u.username || u.password || u.port) return null;
    if (u.origin === api || !u.hostname.includes(".") ||
      /(^localhost$|\.localhost$|\.local$|\.internal$|\.test$|\.invalid$|\.lan$|^127\.|^10\.|^192\.168\.|^169\.254\.|^172\.(1[6-9]|2\d|3[01])\.)/i.test(u.hostname)) return null;
    if ([...u.searchParams.keys()].some(k => sensitive.test(k))) return null;
    u.hash = "";
    return u.href.length <= 2048 ? u.href : null;
  } catch { return null; }
}
async function badge(tabId, text, color) {
  await chrome.action.setBadgeBackgroundColor({tabId, color});
  await chrome.action.setBadgeText({tabId, text});
}
async function run(nav, manual=false) {
  if (nav.frameId !== 0 || nav.tabId < 0) return;
  if (nav.url.startsWith(chrome.runtime.getURL("warning.html"))) return;
  const {enabled=false, api=DEFAULT_API}=await chrome.storage.local.get(["enabled","api"]);
  const tabId=nav.tabId, storageKey=key(tabId);
  const generation=crypto.randomUUID();
  await chrome.storage.session.set({[storageKey]:{generation, status:"idle"}});
  await badge(tabId,"","#167261");
  const url=eligible(nav.url,api);
  if ((!enabled && !manual) || !url) return;
  const host=new URL(url).hostname;
  await chrome.storage.session.set({[storageKey]:{generation,status:"checking",host}});
  let result;
  try {
    const r=await fetch(api+"/api/scans",{method:"POST",credentials:"omit",redirect:"error",
      headers:{"Content-Type":"application/json","X-Requested-With":"LinkSentry"},
      body:JSON.stringify({url}),signal:AbortSignal.timeout(6500)});
    if(!r.ok) throw Error("unavailable");
    result=await r.json();
  } catch { result={status:"unable_to_assess",verdict:null,reasons:["The detection service is unavailable."]}; }
  const current=(await chrome.storage.session.get(storageKey))[storageKey];
  const frame=await chrome.webNavigation.getFrame({tabId,frameId:0});
  if(!frame || current?.generation!==generation || (nav.documentId && frame.documentId!==nav.documentId) ||
      eligible(frame.url,api)!==url) return;
  const status=result.status==="complete" ? result.verdict : "Unable to assess";
  const addressOnly=result.analysis_mode==="url_only";
  await chrome.storage.session.set({[storageKey]:{generation,host,status,addressOnly,knownUrl:result.analysis_mode==="known_url",pageNote:result.page_note||null,reasons:result.reasons||[],confidence:result.confidence??null}});
  if(status==="Phishing") {
    await badge(tabId,"!","#ac392d");
    await chrome.tabs.update(tabId,{url:chrome.runtime.getURL("warning.html")});
  } else {
    await badge(tabId,status==="Inconclusive"?"?":addressOnly?"URL":status==="Legitimate"?"OK":"?",status==="Inconclusive"?"#675e4e":addressOnly?"#426476":status==="Legitimate"?"#167261":"#675e4e");
  }
}
chrome.webNavigation.onCommitted.addListener(nav=>{run(nav).catch(()=>{});});
chrome.webNavigation.onHistoryStateUpdated.addListener(nav=>{run(nav).catch(()=>{});});
chrome.tabs.onRemoved.addListener(id=>{chrome.storage.session.remove(key(id));});
chrome.runtime.onMessage.addListener((msg,sender,respond)=>{
  if(sender.id!==chrome.runtime.id || !sender.url?.startsWith(chrome.runtime.getURL("")) || msg.type!=="check") return;
  (async()=>{
    const [tab]=await chrome.tabs.query({active:true,lastFocusedWindow:true});
    if(tab?.id) {
      const frame=await chrome.webNavigation.getFrame({tabId:tab.id,frameId:0});
      if(frame) await run({tabId:tab.id,frameId:0,url:frame.url,documentId:frame.documentId},true);
    }
    respond({ok:true});
  })().catch(()=>respond({ok:false}));
  return true;
});
