import {api, icon as i, escape as e, passwordField, notice, pageHeading, statusName} from "./ui.js";
import {scanner, report, history as historyView, extension, result, historyContent} from "./views.js";
import {admin} from "./admin.js";

const $ = selector => document.querySelector(selector);
const state = {user:null, status:null, history:null, historyError:"", draft:"", busy:false, result:null, scanError:"",
  admin:null, adminError:"", adminTab:"reports", reportURL:"", reportReason:"", reportReceipt:null};
const labels = {scanner:"Link scanner",history:"Scan history",report:"Report a link",extension:"Browser extension",admin:"Administration"};
let view = "scanner", sessionEpoch = 0, historySequence = 0, adminSequence = 0;
let currentDialog="", confirmAction=null, previousFocus=null;

function layout() {
  const groups=[["WORKSPACE",[["scanner","scan"],["history","history"],["report","flag"]]],["TOOLS",[["extension","puzzle"]]]];
  if (state.user?.role==="admin") groups.push(["MANAGEMENT",[["admin","sliders"]]]);
  $("#nav").innerHTML=groups.map(([label,items])=>'<div class="nav-group"><span class="nav-kicker">'+label+'</span>'+items.map(([key,glyph])=>'<a href="#'+key+'" class="nav-item '+(view===key?'active':'')+'" '+(view===key?'aria-current="page"':'')+'>'+i(glyph,18)+e(labels[key])+'</a>').join("")+'</div>').join("");
  $("#crumb").textContent=labels[view] || "Page unavailable";
  $("#menu").innerHTML=i("menu",20);
  $("#account").innerHTML=state.user?'<button type="button" class="account-button" data-account><span class="avatar">'+i("user",14)+'</span>'+e(state.user.name||"My account")+i("down",12)+'</button>':'<button type="button" class="account-button" data-auth="login"><span class="avatar">'+i("user",14)+'</span>Sign in</button>';
  const ready = state.status?.ready;
  $("#side-status").innerHTML='<span class="live-dot '+(ready?'on':'')+'"></span><span><b>Detection service</b>'+e(state.status===null?"Checking status…":ready?"Service online":"Service unavailable")+'</span>';
}
function render() {
  layout(); document.title=(labels[view]||"Page unavailable")+" · LinkSentry";
  const views={scanner, history:historyView, report, extension, admin};
  $("#main").innerHTML=Object.hasOwn(views,view)?views[view](state):pageHeading("Page unavailable","Use the link scanner to return to the workspace.")+'<a class="secondary" href="#scanner">Open scanner '+i("arrow",15)+'</a>';
  if(view==="scanner") paintScan();
}
function paintScan() {
  const feedback=$("#scan-feedback"); if (!feedback) return;
  document.querySelector(".hero")?.classList.toggle("scanning",state.busy);
  feedback.innerHTML=state.busy?'<div class="scan-progress"><span class="spinner"></span> Inspecting the website…</div>':state.scanError?notice(state.scanError):state.result?result(state.result):"";
}
function setMenu(open) { document.body.classList.toggle("menu-open",open); $("#menu").setAttribute("aria-expanded",String(open)); $("#scrim").hidden=!open; }
function route() {
  view=location.hash.slice(1) || "scanner";setMenu(false);
  if ($("#dialog").open) closeDialog();
  render();
  if (view==="history" && state.user) loadHistory();
  if (view==="admin" && state.user?.role==="admin") loadAdmin();
  window.scrollTo(0,0);
}
window.addEventListener("hashchange",route);
$("#skip").addEventListener("click",event=>{event.preventDefault();$("#main").focus()});
function announce(s){$("#announcement").textContent=s;}
async function serviceStatus(){try {state.status=await api("/api/status");} catch {state.status={ready:false};}layout();}
async function loadHistory(append=false) {
  if (!state.user) return;
  const epoch=sessionEpoch,seq=++historySequence;
  const current=()=>epoch===sessionEpoch&&seq===historySequence;
  try{const offset=append?(state.history?.length||0):0; const response=await api("/api/history?offset="+offset); if(!current()) return;const items=response.items||[];state.history=append?[...(state.history||[]),...items]:items;state.hasMore=items.length===100;state.historyError="";}
  catch(err){if(!current()) return;state.historyError=err.message;}
  if(view==="history")render(); else if(view==="scanner" && $("#home-history"))$("#home-history").innerHTML=historyContent(state,true);
}
async function loadAdmin() {
  if (state.user?.role!=="admin")return;
  const epoch=sessionEpoch,seq=++adminSequence;const current=()=>epoch===sessionEpoch && seq===adminSequence;
  try{const response=await api("/api/admin/overview");if(!current())return;state.admin=response;state.adminError="";}
  catch(err){if(!current())return;state.adminError=err.message;}
  if(view==="admin"&&!document.querySelector(".review-form :focus"))render();
}
function updateUser(user){
  sessionEpoch++;state.user=user;state.history=null;state.historyError="";state.admin=null;state.adminError="";state.result=null;state.scanError="";state.busy=false;state.draft="";state.reportReceipt=null;
}
function openDialog(kind,html){
  const dlg=$("#dialog"); if(!dlg.open)previousFocus=document.activeElement;currentDialog=kind;
  $("#dialog-body").innerHTML='<button class="icon-button modal-close" type="button" aria-label="Close dialog" data-close>'+i("x",19)+'</button>'+html;
  dlg.setAttribute("aria-labelledby","dialog-title"); if(!dlg.open)dlg.showModal();
  const focus=dlg.querySelector("[data-autofocus],input,select,textarea") || dlg.querySelector(".modal-close");focus?.focus();
}
function closeDialog(){if($("#dialog").open)$("#dialog").close();}
$("#dialog").addEventListener("close",()=>{const origin=previousFocus;currentDialog="";confirmAction=null;previousFocus=null;if(origin?.isConnected)origin.focus();});
$("#dialog").addEventListener("click",ev=>{if(ev.target!==$("#dialog"))return;const r=$("#dialog").getBoundingClientRect();if(ev.clientX<r.left||ev.clientX>r.right||ev.clientY<r.top||ev.clientY>r.bottom)closeDialog()});
function auth(kind) {
  const signup=kind==="register";
  openDialog(kind,'<span class="modal-brand"><img src="/assets/mark.svg" width="29" height="32" alt=""></span><h2 id="dialog-title">'+(signup?'Create an account':'Welcome back')+'</h2><p class="modal-intro">'+(signup?'Create your private LinkSentry workspace.':'Sign in to your LinkSentry workspace.')+'</p><form id="auth-form" data-kind="'+kind+'">'+(signup?'<label class="field">Name<input name="name" autocomplete="name" maxlength="80" required></label>':'')+'<label class="field">Email address<input name="email" type="email" autocomplete="email" maxlength="254" required></label>'+passwordField(signup?"new-password":"current-password",signup?8:1)+(signup?'<p class="field-hint">Use at least 8 characters.</p>':'')+'<div class="form-message"></div><button type="submit" class="primary fill">'+(signup?'Create account':'Sign in')+i("arrow",16)+'</button></form><div class="auth-switch">'+(signup?'Already have an account?':'New to LinkSentry?')+' <button class="text-button" data-auth="'+(signup?'login':'register')+'">'+(signup?'Sign in':'Create an account')+'</button></div>');
}
function account() {
  openDialog("account",'<span class="modal-brand">'+i("user",22)+'</span><h2 id="dialog-title">'+e(state.user?.name||"Your account")+'</h2><p class="modal-intro">'+e(state.user?.email)+'</p><div class="form-message"></div><button class="secondary" data-logout>'+i("logout",15)+' Sign out</button>');
}
function confirmBox(title, desc, label, action){
  openDialog("confirm",'<span class="modal-brand">'+i("sliders",22)+'</span><h2 id="dialog-title">'+e(title)+'</h2><p class="modal-intro">'+e(desc)+'</p><div class="form-message"></div><div class="modal-actions"><button class="secondary" data-close>Cancel</button><button class="primary" data-confirm>'+e(label)+'</button></div>');confirmAction=action;
}
function normalizeURL(input){
  const value=String(input||"").trim();
  if(!value)throw new Error("Enter a website address.");
  const address=/^[a-z][a-z\d+.-]*:/i.test(value)?value:"https://"+value;
  let parsed;try{parsed=new URL(address)}catch{throw new Error("Enter a valid public website address.")}
  if(!["http:","https:"].includes(parsed.protocol)||!parsed.hostname||parsed.username||parsed.password||/\s/.test(value))throw new Error("Enter a public HTTP or HTTPS address without credentials or spaces.");
  return address;
}
async function submitScan(form){
  if(state.busy)return;const epoch=sessionEpoch;state.draft=form.elements.url.value;state.result=null;state.scanError="";
  try{const url=normalizeURL(state.draft);state.busy=true;form.querySelector("button").disabled=true;form.querySelector("button").textContent="Checking…";paintScan();const reply=await api("/api/scans","POST",{url});if(epoch!==sessionEpoch)return;state.result=reply;announce("Scan complete. "+statusName(reply));if(state.user)loadHistory();}
  catch(err){if(epoch===sessionEpoch){state.scanError=err.message;announce(err.message);}}
  finally{if(epoch===sessionEpoch){state.busy=false;if(view==="scanner")render();}}
}
function formError(form,err){const box=form.querySelector(".form-message");if(box)box.innerHTML=notice(err.message||"Something went wrong. Try again.");}
async function submitReport(form){
  state.reportURL=form.elements.url.value;state.reportReason=form.elements.reason.value;
  const b=form.querySelector("button[type=submit]");b.disabled=true;
  try {const url=normalizeURL(state.reportURL);const reply=await api("/api/reports","POST",{url,reason:state.reportReason.trim()});state.reportReceipt=reply.id;state.reportURL="";state.reportReason="";if(view==="report")render();announce("Report submitted.");}
  catch(err){if(err.status===401){auth("login");announce("Sign in to submit your report.");}else formError(form,err);}
  finally{b.disabled=false;}
}
async function submitAuth(form){
  const kind=form.dataset.kind, b=form.querySelector("[type=submit]"); b.disabled=true;
  try{
    await api("/api/auth/"+kind,"POST",Object.fromEntries(new FormData(form)));
    const data=await api("/api/session");
    if(!data.user && kind==="register"){auth("login");$("#auth-form .form-message").innerHTML=notice("Your account is ready. Sign in to continue.","success");return;}
    if(!data.user)throw new Error("The session could not be started. Please sign in again.");
    updateUser(data.user);closeDialog();render();loadHistory();if(view==="admin")loadAdmin();announce("Signed in.");
  }catch(err){formError(form,err)}finally{b.disabled=false}
}
async function submitReview(form){
  const b=form.querySelector("[type=submit]");b.disabled=true;
  try{await api("/api/admin/reports/"+encodeURIComponent(form.dataset.id),"PATCH",Object.fromEntries(new FormData(form)));form.querySelector(":focus")?.blur();await loadAdmin();announce("Review saved.");}
  catch(err){formError(form,err)}finally{b.disabled=false}
}
document.addEventListener("submit",ev=>{
  const f=ev.target;
  if(!["scan-form","auth-form","report-form"].includes(f.id)&&!f.classList.contains("review-form"))return;
  ev.preventDefault();
  if(f.id==="scan-form")submitScan(f);else if(f.id==="report-form")submitReport(f);else if(f.id==="auth-form")submitAuth(f);else submitReview(f);
});
document.addEventListener("input",ev=>{const input=ev.target;if(input.id==="scan-url")state.draft=input.value;if(input.form?.id==="report-form"){if(input.name==="url")state.reportURL=input.value;else if(input.name==="reason")state.reportReason=input.value;}});
document.addEventListener("click",async ev=>{
  const b=ev.target.closest("button,a");if(ev.target.id==="scrim"){setMenu(false);return}if(!b)return;
  if(b.id==="menu"){setMenu(!document.body.classList.contains("menu-open"));return}
  if(b.hasAttribute("data-auth")){auth(b.dataset.auth);return}
  if(b.hasAttribute("data-account")){account();return}
  if(b.hasAttribute("data-close")){closeDialog();return}
  if(b.hasAttribute("data-password")){const el=b.parentElement.querySelector("input");const show=el.type==="password";el.type=show?"text":"password";b.setAttribute("aria-pressed",String(show));b.setAttribute("aria-label",show?"Hide password":"Show password");return}
  if(b.hasAttribute("data-logout")){b.disabled=true;try{await api("/api/auth/logout","POST",{});updateUser(null);state.reportURL="";state.reportReason="";closeDialog();if(view==="admin")location.hash="scanner";else render();announce("Signed out.");}catch(err){formError($("#dialog-body"),err);}finally{b.disabled=false;}return}
  if(b.hasAttribute("data-reload-history")){loadHistory();return}
  if(b.hasAttribute("data-more-history")){b.disabled=true;loadHistory(true);return}
  if(b.hasAttribute("data-dismiss-result")){state.result=null;paintScan();$("#scan-url")?.focus();return}
  if(b.hasAttribute("data-report-result")){state.reportURL=state.draft;state.reportReceipt=null;location.hash="report";return}
  if(b.hasAttribute("data-new-report")){state.reportReceipt=null;render();return}
  if(b.hasAttribute("data-history-index")){const row=state.history?.[Number(b.dataset.historyIndex)];if(row)openDialog("history",'<h2 id="dialog-title">Scan details</h2>'+result(row,true));return}
  if(b.hasAttribute("data-check-home")){
    const host=b.dataset.checkHome;
    closeDialog();
    if(state.busy)return;
    state.draft="https://"+(host.includes(":")?"["+host+"]":host)+"/";
    if(view!=="scanner")location.hash="scanner";
    view="scanner";render();submitScan($("#scan-form"));return;
  }
  if(b.hasAttribute("data-admin-tab")){state.adminTab=b.dataset.adminTab;render();return}
  if(b.hasAttribute("data-admin-refresh")){loadAdmin();return}
  if(b.hasAttribute("data-start-training")){confirmBox("Train a candidate model?","Training uses the reviewed dataset. The current release continues serving scans until an administrator approves a candidate.","Start training",async()=>{await api("/api/admin/training","POST",{});state.adminTab="jobs";});return}
  if(b.hasAttribute("data-activate")){const id=b.dataset.activate;confirmBox("Activate this release?","New scans will use model "+id+". Earlier scan records retain their original model version.","Activate release",()=>api("/api/admin/releases/"+encodeURIComponent(id)+"/activate","POST",{}));return}
  if(b.hasAttribute("data-confirm")&&confirmAction){const action=confirmAction;b.disabled=true;try{await action();closeDialog();await loadAdmin();await serviceStatus();announce("Administrator action completed.");}catch(err){formError($("#dialog-body"),err);}finally{b.disabled=false;}}
});
document.addEventListener("keydown",ev=>{if(ev.key==="Escape"&&document.body.classList.contains("menu-open")){setMenu(false);$("#menu").focus();}});
route();serviceStatus();
api("/api/session").then(({user})=>{if(user){updateUser(user);render();loadHistory();if(view==="admin")loadAdmin();}}).catch(()=>{});
setInterval(()=>{if(!document.hidden)serviceStatus();},60000);
setInterval(()=>{if(view==="admin" && !document.hidden && !$("#dialog").open && state.adminTab==="jobs" && state.admin?.jobs?.some(j=>["running","queued"].includes(j.status)))loadAdmin();},5000);
