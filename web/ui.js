export const escape = value => String(value ?? "").replace(/[&<>"']/g, char => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[char]));
export function icon(name, size = 18) { return '<svg class="icon" aria-hidden="true" width="'+size+'" height="'+size+'"><use href="/assets/icons.svg#'+name+'"/></svg>'; }
export async function api(path, method = "GET", data) {
  let response;
  try { response = await fetch(path, {method, credentials:"same-origin", cache:"no-store", headers:{"Content-Type":"application/json","X-Requested-With":"LinkSentry"}, body:data === undefined ? undefined : JSON.stringify(data)}); }
  catch { throw new Error("The service could not be reached. Check your connection and try again."); }
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = payload.detail || payload.message;
    const message = Array.isArray(detail) ? detail.map(item => item.msg).join(". ") : typeof detail === "string" ? detail : "The request could not be completed.";
    const err = new Error(message); err.status = response.status; throw err;
  }
  return payload;
}
export function localTime(value) {
  if (!value) return "Time unavailable";
  let raw = String(value);
  if (/^\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d+)?$/.test(raw)) raw = raw.replace(" ","T")+"Z";
  const date = new Date(raw);
  return isNaN(date) ? "Time unavailable" : date.toLocaleString(undefined, {month:"short", day:"numeric", year:"numeric", hour:"numeric", minute:"2-digit"});
}
export function statusName(row) {
  if (row.analysis_mode === "known_url") return "Reported phishing";
  if (row.verdict === "Inconclusive") return "Inconclusive";
  if (row.analysis_mode === "url_only") return row.verdict === "Phishing" ? "Suspicious address" : "No URL warning";
  if (row.verdict === "Legitimate") return "Likely legitimate";
  if (row.verdict === "Phishing") return "Likely phishing";
  return "No verdict recorded";
}
export function statusStyle(row) {
  if (row.verdict === "Inconclusive") return "unknown";
  if (row.verdict === "Phishing") return "danger";
  if (row.analysis_mode === "url_only") return "limited";
  return row.verdict === "Legitimate" ? "good" : "unknown";
}
export function tag(row) { return '<span class="tag '+statusStyle(row)+'"><i></i>'+escape(statusName(row))+'</span>'; }
export function pageHeading(title, description) { return '<div class="page-heading"><h1>'+escape(title)+'</h1><p>'+escape(description)+'</p></div>'; }
export function emptyState(glyph,title,desc,action="") { return '<div class="empty"><span class="empty-icon">'+icon(glyph,24)+'</span><div><h3>'+escape(title)+'</h3><p>'+escape(desc)+'</p>'+action+'</div></div>'; }
export function notice(s, type="error") { return '<div class="notice '+type+'" role="'+(type==="error"?"alert":"status")+'">'+icon(type==="error"?"warn":"check")+'<span>'+escape(s)+'</span></div>'; }
export function passwordField(autocomplete="current-password", min=1) { return '<label class="field">Password<span class="password-wrap"><input name="password" type="password" autocomplete="'+autocomplete+'" minlength="'+min+'" maxlength="128" required><button type="button" data-password aria-label="Show password" aria-pressed="false">'+icon("eye")+'</button></span></label>'; }
export function summarizeReasons(row) { return (row.reasons || []).map(reason => typeof reason === "string" ? reason : reason?.message || reason?.text || "").filter(Boolean); }
