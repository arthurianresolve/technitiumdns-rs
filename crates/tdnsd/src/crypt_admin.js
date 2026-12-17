"use strict";
const byId = id => document.getElementById(id);
function clearView() {
    byId("details").hidden = true;
    byId("stamp").value = "";
    byId("schedule").replaceChildren();
    byId("reload").disabled = true;
}
byId("token").oninput = clearView;
async function refresh(reload) {
    if (reload && !confirm("Reload the configured file? Omitted certificates will stop serving new queries.")) return;
    clearView();
    const token = byId("token");
    const headers = {Authorization: "Bearer " + token.value};
    token.disabled = byId("read").disabled = true;
    const message = byId("message");
    message.textContent = "Reading listener state…";
    async function request(path, method) {
        const response = await fetch("/dnscrypt/" + path, {method, headers, credentials:"omit", redirect:"error"});
        if (!response.ok) throw new Error(({401:"Check the access token.",403:"Operator access required.",409:"Bundle rejected. The previous schedule is still active."})[response.status] || "Check listener state before retrying.");
        return response.json();
    }
    try {
        if (reload) await request("reload","POST");
        const data = await request("status","GET");
        const now = Date.now()/1000;
        const valid = data.certificates.filter(c => c.start <= now && now <= c.end);
        const utc = n => new Date(n * 1000).toUTCString();
        for (const c of data.certificates) {
            const row = document.createElement("li");
            const state = c.start > now ? "Scheduled" : c.end < now ? "Expired" :
                valid.some(v => v.suite === c.suite && v.serial > c.serial) ? "Retained" : "Advertised";
            row.textContent = [state, "Serial " + c.serial, c.suite === 2 ? "XChaCha20" : "XSalsa20",
                utc(c.start) + " to " + utc(c.end)].join(" · ");
            byId("schedule").append(row);
        }
        byId("stamp").value = data.stamp;
        byId("details").hidden = false;
        byId("reload").disabled = !data.canReload;
        message.textContent = valid.length ? "Schedule as of " + utc(now) : "No certificate currently valid.";
    } catch (e) { message.textContent = e.message; }
    finally { token.disabled = byId("read").disabled = false; }
}
byId("read").onclick = () => refresh(false);
byId("reload").onclick = () => refresh(true);
