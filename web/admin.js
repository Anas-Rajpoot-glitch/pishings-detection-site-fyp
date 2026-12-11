import {escape as e, icon as i, pageHeading, localTime, emptyState, notice} from "./ui.js";

function reportCard(row) {
  const pending = String(row.status).toLowerCase() === "pending";
  return '<article class="report-card"><div class="admin-line"><div><h3>'+e(row.host)+'</h3><small>Report #'+e(row.id)+' · '+e(localTime(row.created_at))+'</small></div><span class="neutral-tag">'+e(row.status)+'</span></div><p>'+e(row.reason||"No reason provided.")+'</p>'+
  (row.display_url?'<p class="review-address"><b>Submitted address</b> '+e(row.display_url)+'</p>':'')+(row.review_note?'<p><b>Review note</b> '+e(row.review_note)+'</p>':'')+
  (pending?'<details><summary>Review report</summary><form class="review-form" data-id="'+e(row.id)+'"><label class="field">Decision<select required name="decision"><option value="">Choose a decision</option><option value="phishing">Verified phishing</option><option value="legitimate">Verified legitimate</option><option value="dismissed">Dismiss report</option></select></label><label class="field">Review note<textarea required maxlength="500" rows="2" name="note" placeholder="Record the evidence for your decision."></textarea></label><div class="form-message"></div><button class="primary" type="submit">Save review</button></form></details>':'')+'</article>';
}
function releaseCard(row) {
  const measure=row.metrics?.test?.combined || row.metrics?.selected?.combined?.validation;
  const statName=row.metrics?.test?.combined?"Held-out test":"Validation";
  const metrics=measure?'<div class="readings admin-readings">'+[["Accuracy",measure.accuracy],["Phishing recall",measure.recall],["False positive rate",measure.false_positive_rate]].filter(([,v])=>Number.isFinite(v)).map(([label,v])=>'<div><span>'+statName+' · '+label+'</span><b>'+e((v*100).toFixed(1))+'%</b></div>').join("")+'</div>':"";

  return '<article class="report-card"><div class="admin-line"><div><h3>'+e(row.id)+'</h3><small>'+e(localTime(row.created_at))+'</small></div><span class="neutral-tag">'+e(row.active?"Active":row.status||"Candidate")+'</span></div>'+
  metrics+(row.metrics && Object.keys(row.metrics).length?'<details><summary>Evaluation metrics</summary><pre>'+e(JSON.stringify(row.metrics,null,2))+'</pre></details>':'')+
  (!row.active?'<button class="secondary" data-activate="'+e(row.id)+'">Activate release</button>':'')+'</article>';
}
export function admin(state) {
  const intro=pageHeading("Administration","Review submitted links, train candidate models, and manage detection releases.");
  if (!state.user || state.user.role!=="admin") return intro+'<section class="panel">'+emptyState("lock","Administrator access required","Sign in with an administrator account to open this workspace.",state.user?"":'<button class="text-button" data-auth="login">Sign in</button>')+'</section>';
  if (state.adminError) return intro+notice(state.adminError)+'<button class="secondary" data-admin-refresh>Try again</button>';
  if (!state.admin) return intro+'<section class="panel"><p class="placeholder" role="status">Loading administrator workspace…</p></section>';
  const {reports=[],releases=[],jobs=[]}=state.admin;
  const tabs=[["reports","Reports",reports.length],["releases","Model releases",releases.length],["jobs","Training jobs",jobs.length]];
  const tab=state.adminTab;
  const rows=tab==="reports"?(reports.length?reports.map(reportCard).join(""):emptyState("flag","No reports to review","Submitted website reports will appear here.")):tab==="releases"?(releases.length?releases.map(releaseCard).join(""):emptyState("layers","No model releases","Train a model to create a candidate release.")):(jobs.length?jobs.map(j=>'<article class="report-card"><div class="admin-line"><div><h3>Training job #'+e(j.id)+'</h3><small>'+e(localTime(j.created_at))+'</small></div><span class="neutral-tag">'+e(j.status)+'</span></div>'+(j.detail?'<p>'+e(j.detail)+'</p>':'')+'</article>').join(""):emptyState("clock","No training jobs yet","Start a training job to evaluate a candidate model."));
  return intro+'<section class="panel admin-panel"><div class="admin-toolbar"><div class="tabs" aria-label="Administrator sections">'+tabs.map(([key,label,n])=>'<button type="button" class="'+(tab===key?'selected':'')+'" data-admin-tab="'+key+'" aria-pressed="'+(key===tab)+'">'+label+' <small>'+n+'</small></button>').join("")+'</div><div class="tool-actions"><button class="icon-button" data-admin-refresh aria-label="Refresh administrator workspace">'+i("refresh",16)+'</button><button class="primary" data-start-training>'+i("play",15)+' Train model</button></div></div>'+rows+'</section>';
}
