import {escape as e, icon as i, pageHeading as heading, emptyState as empty, localTime, tag, statusStyle, statusName, summarizeReasons} from "./ui.js";
export function historyRows(items, compact=false) {
  const list = compact ? items.slice(0,3) : items;
  return '<div class="history-list">'+list.map((row,idx)=>'<button class="history-row" data-history-index="'+idx+'"><span class="row-icon">'+i("globe",18)+'</span><span class="row-main"><strong>'+e(row.host)+'</strong><small>'+e(localTime(row.created_at))+'</small></span>'+tag(row)+i("chev",15)+'</button>').join("")+'</div>';
}
export function historyContent(state, compact=false) {
  if (!state.user) return empty("history","Your scan history starts here","Sign in to keep a private record of the websites you check.",'<button type="button" class="text-button" data-auth="login">Sign in to view history '+i("arrow",14)+'</button>');
  if (state.historyError) return empty("info","History is unavailable",state.historyError,'<button class="text-button" data-reload-history>Try again '+i("refresh",14)+'</button>');
  if (!state.history) return '<p class="placeholder" role="status">Loading scan history…</p>';
  if (!state.history.length) return empty("history","No scans yet","Your completed and incomplete checks will appear here.",compact ? "" : '<a class="text-button" href="#scanner">Scan a website '+i("arrow",14)+'</a>');
  return historyRows(state.history,compact) + (!compact && state.hasMore ? '<div class="more-row"><button class="secondary" data-more-history>Load older scans</button></div>' : "");
}
export function scanner(state) {
  const button = state.busy ? 'Checking…' : 'Scan website';
  return heading("Link scanner","Check a public website for signs of phishing before you trust it.")+
    '<section class="hero" aria-labelledby="scanner-title"><div class="hero-art" aria-hidden="true"></div><div class="hero-copy"><span class="hero-eyebrow">'+i("scan",16)+' URL ANALYSIS</span><h2 id="scanner-title">Analyze a website<span>.</span></h2><p>Inspect the address, domain records, and page structure in one scan.</p><form id="scan-form" class="scan-form"><div class="scan-input">'+i("link",19)+'<label class="sr" for="scan-url">Website address</label><input id="scan-url" name="url" type="text" inputmode="url" spellcheck="false" autocapitalize="none" autocomplete="off" placeholder="Enter a URL, e.g. https://example.com" required maxlength="2048" value="'+e(state.draft)+'"></div><button class="scan-button" '+(state.busy?"disabled":"")+'>'+button+' '+i(state.busy?"clock":"arrow",17)+'</button></form><div class="hero-note">'+i("lock",13)+' Public HTTP and HTTPS websites</div></div></section>'+
    '<div id="scan-feedback" aria-live="polite" aria-atomic="true"></div>'+
    '<div class="section-label"><h2>Workspace overview</h2><span class="label-rule"></span></div><div class="overview"><section class="panel history-panel"><div class="panel-head"><div class="heading-icon">'+i("history")+'<h2>Recent scans</h2></div><a class="text-link" href="#history">View history '+i("arrow",14)+'</a></div><div id="home-history">'+historyContent(state,true)+'</div></section>'+
    '<section class="extension-promo"><div class="promo-top"><span class="promo-icon">'+i("puzzle",24)+'</span><div class="promo-decoration" aria-hidden="true"><b></b><b></b><b></b></div></div><h2>Browser extension</h2><p>Get automatic phishing warnings as you browse in Chrome or Edge.</p><a class="text-link" href="#extension">Set up extension '+i("arrow",15)+'</a></section></div>'+
    '<div class="section-label lower"><h2>What gets checked</h2><span class="label-rule"></span></div><div class="checks-grid">'+
    [["link","Address signals","URL structure, characters, and redirects."],["globe","Domain records","Available registration and DNS details."],["browser","Page structure","Forms, links, and embedded content."]].map(x=>'<div class="check-tile"><span>'+i(x[0],20)+'</span><div><h3>'+x[1]+'</h3><p>'+x[2]+'</p></div></div>').join("")+'</div>';
}
export function result(row, historyDetail=false) {
  const style = statusStyle(row), completed = row.status==="complete" && row.verdict;
  const title = statusName(row), reasons=summarizeReasons(row);
  const addressOnly = row.analysis_mode === "url_only";
  const known = row.analysis_mode === "known_url";
  const scope = known ? "Exact URL match" : addressOnly ? "Address only" : completed ? "Address and page" : "Historical scan";
  const advice = known ? "This address has a historical phishing report. Avoid entering passwords or payment details."
    : row.verdict==="Inconclusive" ? "There is insufficient evidence to trust this link. Verify its destination independently before sharing information."
    : addressOnly
    ? (style==="danger" ? "The address resembles known phishing links. Avoid entering passwords or payment details." : "The URL model did not flag this address. Page content and forms could not be checked.")
    : style==="danger" ? "Avoid entering passwords or payment details on this site."
    : completed ? "The model found the available evidence consistent with a legitimate website. Check the domain before sharing sensitive information."
    : "The scanner did not record a verdict for this visit.";
  let confidence = Number(row.confidence);
  const score = completed && row.confidence != null && Number.isFinite(confidence) ? Math.round(confidence*100)+"%" : "—";
  return '<section class="result '+style+'" aria-label="Scan result" data-mode="'+e(row.analysis_mode || (completed?"combined":"unavailable"))+'"><div class="result-top"><span class="result-emblem">'+i(style==="good"?"shield":style==="danger"?"warn":"info",25)+'</span><div class="result-title"><span class="kicker">'+e(scope.toUpperCase())+'</span><h2>'+e(title)+'</h2></div>'+(!historyDetail?'<button class="icon-button dismiss-result" data-dismiss-result aria-label="Dismiss scan result">'+i("x")+'</button>':'')+'</div><strong class="result-host">'+e(row.host)+'</strong><p>'+e(advice)+'</p>'+
    (addressOnly && row.page_note ? '<p class="page-note">'+i("info",16)+e(row.page_note)+'</p>':'')+
    (historyDetail && !row.url_model_version ? '<p class="page-note">'+i("history",16)+'This saved result predates the Kaggle URL checks. Paste the original address for a current assessment.</p>':'')+
    (completed?'<div class="readings">'+(known?'<div><span>Report source</span><b>'+e(row.source)+'</b></div>':row.confidence!=null?'<div><span>Model confidence</span><b>'+e(score)+'</b></div>':'')+'<div><span>Scan time</span><b>'+(Number.isFinite(row.elapsed_ms)?e((row.elapsed_ms/1000).toFixed(2))+' s':'—')+'</b></div></div>':'')+
    (reasons.length?'<h3>Observed signals</h3><ul class="signals">'+reasons.map(s=>'<li>'+i("info",15)+e(s)+'</li>').join("")+'</ul>':'')+
    (completed && row.model_comparison?.length ? modelComparison(row) : '')+
    (historyDetail?'<div class="result-actions"><button type="button" class="text-button" data-check-home="'+e(row.host)+'">'+i("refresh",15)+' Scan domain homepage</button></div>':'<div class="result-actions"><button type="button" class="text-button" data-report-result>'+i("flag",15)+' Report this website</button></div>')+'</section>';
}
function modelComparison(row) {
  const entries = row.model_comparison.map(model => '<tr><th scope="row">'+e(model.name)+'</th><td>'+e(model.verdict)+'</td><td>'+e(Math.round(model.confidence*100))+'%</td></tr>').join("");
  return '<details class="model-comparison"><summary>Compare model predictions</summary><p>The active detector is '+e(row.model_name)+'. Each model below assessed the same page evidence using its own decision threshold.</p><table><thead><tr><th>Model</th><th>Verdict</th><th>Confidence</th></tr></thead><tbody>'+entries+'</tbody></table></details>';
}
export function history(state) {
  return heading("Scan history","Review the results of your previous website checks.")+
    '<section class="panel wide-panel"><div class="panel-head"><div class="heading-icon">'+i("history")+'<h2>Your scans</h2></div>'+(state.user?'<button class="icon-button" data-reload-history aria-label="Refresh history">'+i("refresh",17)+'</button>':'')+'</div>'+historyContent(state)+'</section>';
}
export function report(state) {
  return heading("Report a link","Send a suspicious website to the review team.")+
    '<div class="split-view"><section class="panel form-panel"><div class="heading-icon">'+i("flag")+'<h2>Website report</h2></div>'+
    (state.reportReceipt?'<div class="success-block"><span>'+i("check",26)+'</span><h3>Report received</h3><p>Your report has been added to the review queue.</p><small>Receipt #'+e(state.reportReceipt)+'</small><button class="secondary" data-new-report>Submit another report</button></div>':
    '<form id="report-form"><label class="field">Website URL<input type="text" inputmode="url" name="url" placeholder="https://example.com" spellcheck="false" autocapitalize="none" required maxlength="2048" value="'+e(state.reportURL)+'"></label><label class="field">Reason for reporting (optional)<textarea name="reason" rows="5" maxlength="700" placeholder="Describe what made the website look suspicious.">'+e(state.reportReason)+'</textarea></label><div class="form-message"></div><button class="primary" type="submit">Submit report '+i("arrow",16)+'</button></form>')+'</section><aside class="aside-card"><span class="aside-icon">'+i("shield",24)+'</span><h2>How review works</h2><p>A reviewer checks your report and the available evidence. A reported link gets a phishing label only after review.</p><p>Keep passwords, card details, and personal information out of your report.</p></aside></div>';
}
export function extension() {
  return heading("Browser extension","Check websites automatically while you browse in Chrome or Edge.")+
    '<section class="ext-banner"><span class="ext-art" aria-hidden="true">'+i("puzzle",67)+'</span><div><span class="kicker">BROWSER PROTECTION</span><h2>LinkSentry for your browser</h2><p>Receive a warning when the detection service identifies a phishing page.</p><a class="primary" href="/extension.zip" download>'+i("download",17)+' Download extension</a></div></section>'+
    '<section class="panel form-panel installation"><div class="heading-icon">'+i("browser")+'<h2>Install the extension</h2></div><ol class="steps"><li><strong>Extract the download</strong><p>Unzip the extension into a folder you can keep on this computer.</p></li><li><strong>Open your browser’s extensions page</strong><p>In Chrome, open <code>chrome://extensions</code>. In Edge, open <code>edge://extensions</code>. Enable <b>Developer mode</b>.</p></li><li><strong>Load and enable LinkSentry</strong><p>Choose <b>Load unpacked</b> and select the folder with <code>manifest.json</code>. Open the extension and enable automatic checks.</p></li></ol><div class="inline-note">'+i("info",17)+'<span>Keep the detection service running for browser checks. A warning appears after navigation when a phishing verdict is available.</span></div></section>';
}
