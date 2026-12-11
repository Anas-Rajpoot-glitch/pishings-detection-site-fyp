(async () => {
  const tab = await chrome.tabs.getCurrent();
  const key = "tab-" + tab.id;
  const info = (await chrome.storage.session.get(key))[key];
  if (info?.status === "Phishing") {
    const assessment = info.knownUrl
      ? "This address on " + info.host + " matches a historical phishing report."
      : info.addressOnly
      ? "LinkSentry flagged the address of " + info.host + ". Page content could not be checked."
      : "LinkSentry flagged " + info.host + " as phishing.";
    document.querySelector("#summary").textContent = assessment + " Avoid entering passwords or payment details.";
    for (const reason of info.reasons || []) {
      const li = document.createElement("li");
      li.textContent = reason;
      document.querySelector("#reasons").append(li);
    }
  }
  document.querySelector("#safety").onclick = async () => {
    const {api = "http://127.0.0.1:8765"} = await chrome.storage.local.get("api");
    await chrome.tabs.update(tab.id, {url: api});
  };
})();
