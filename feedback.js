const FEEDBACK_API = "https://pulsegrid-feedback.mim2173300.workers.dev";
let feedbackItems = null;
function statusText(status){
  return {thinking:L("تحت التفكير","Under consideration"), planned:L("مخططة","Planned"),
    done:L("تمت","Done"), rejected:L("مرفوضة","Rejected")}[status] || status;
}
async function loadFeedback(){
  const admin = localStorage.getItem("pulsegrid-feedback-admin") || "";
  const response = await fetch(FEEDBACK_API + (admin ? "/admin/list" : "/list"),
    admin ? {headers:{"X-Admin":admin}} : {});
  if(!response.ok) throw new Error("feedback");
  feedbackItems = (await response.json()).items || [];
}
function renderFeedback(){
  const admin = localStorage.getItem("pulsegrid-feedback-admin") || "";
  const items = feedbackItems || [];
  $("view").innerHTML = `
  <section class="panel">
    <h2>${esc(L("ابعت اقتراح أو بلّغ عن مشكلة","Send a suggestion or report a bug"))}</h2>
    <p class="hint">${esc(L("اللي تبعته بيبان هنا بحالته، والحالة بتتحدد من الإدارة","What you send shows here with its status, set by Mazen"))}</p>
    <form id="feedbackForm">
      <div class="grid-form">
        <label>${esc(L("النوع","Type"))}<select id="fbType">
          <option value="suggestion">${esc(L("اقتراح","Suggestion"))}</option>
          <option value="bug">${esc(L("مشكلة","Bug"))}</option></select></label>
        <label>${esc(L("اسمك اختياري","Your name, optional"))}<input id="fbName" maxlength="60"></label>
        <label>${esc(L("العنوان","Title"))}<input id="fbTitle" maxlength="120" required></label>
      </div>
      <label style="display:block;margin-top:10px">${esc(L("التفاصيل","Details"))}
        <textarea id="fbBody" rows="4" maxlength="2000" required style="width:100%;margin-top:6px;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:10px;color:var(--text);font:inherit"></textarea></label>
      <div class="row" style="margin-top:12px">
        <button class="btn primary" type="submit">${esc(L("ابعت","Send"))}</button>
        ${admin ? `<button class="btn ghost small" type="button" id="fbAdminBtn">${esc(L("اخرج من وضع الإدارة","Leave owner mode"))}</button>`
          : `<label style="display:flex;flex-direction:column;gap:4px;font-size:13px;color:var(--muted)">${esc(L("كلمة سر الإدارة","Owner password"))}
               <input id="fbAdminPassword" type="password" autocomplete="current-password" placeholder="••••••••" style="max-width:220px"></label>
             <button class="btn ghost small" type="button" id="fbAdminBtn">${esc(L("دخول وضع الإدارة","Owner mode"))}</button>`}
      </div>
    </form>
  </section>
  <div style="height:16px"></div>
  <section class="panel">
    <h2>${esc(L("اللي وصل","Received"))}</h2>
    ${feedbackItems === null ? `<div class="empty">${esc(L("بيحمل","Loading"))}</div>` :
      items.length ? items.map(item => `<div class="net-row"><div class="grow">
        <b>${esc(item.title)}</b>
        <span>${esc(item.type === "bug" ? L("مشكلة","Bug") : L("اقتراح","Suggestion"))} · ${esc(statusText(item.status))}${admin && item.name ? " · " + esc(item.name) : ""}</span>
        <span>${esc(item.body)}</span></div>
        ${admin ? `<select data-fb-status="${esc(item.id)}">
          ${["thinking","planned","done","rejected"].map(st =>
            `<option value="${st}" ${item.status === st ? "selected" : ""}>${esc(statusText(st))}</option>`).join("")}
        </select>
        <button class="btn ghost small" data-fb-delete="${esc(item.id)}">${esc(L("امسح","Delete"))}</button>` : ""}
      </div>`).join("") : `<div class="empty">${esc(L("لسه ما فيش حاجة وصلت","Nothing received yet"))}</div>`}
  </section>`;
  $("feedbackForm").addEventListener("submit", async event => {
    event.preventDefault();
    try{
      const response = await fetch(FEEDBACK_API + "/submit", {method:"POST",
        headers:{"Content-Type":"application/json"},
        body:JSON.stringify({type:$("fbType").value, name:$("fbName").value,
          title:$("fbTitle").value, body:$("fbBody").value})});
      if(!response.ok) throw new Error("feedback");
      feedbackItems = null; await loadFeedback(); render();
      notice(L("وصلت، شكرًا","Received, thanks"), "ok");
    }catch(e){ notice(L("ما وصلتش، جرب تاني","Could not send, try again"), "error"); }
  });
  $("fbAdminBtn").addEventListener("click", async () => {
    if(admin){ localStorage.removeItem("pulsegrid-feedback-admin"); feedbackItems = null; await loadFeedback().catch(()=>{}); render(); return; }
    const password = $("fbAdminPassword").value.trim();
    if(!password) return;
    localStorage.setItem("pulsegrid-feedback-admin", password);
    try{ await loadFeedback(); render(); notice(L("أهلًا بيك","Welcome, Mazen"), "ok"); }
    catch(e){ localStorage.removeItem("pulsegrid-feedback-admin"); notice(L("كلمة السر غلط","Wrong password"), "error"); }
  });
  document.querySelectorAll("[data-fb-status]").forEach(select =>
    select.addEventListener("change", async () => {
      try{
        const response = await fetch(FEEDBACK_API + "/admin/status", {method:"POST",
          headers:{"Content-Type":"application/json","X-Admin":admin},
          body:JSON.stringify({id:select.dataset.fbStatus, status:select.value})});
        if(!response.ok) throw new Error("feedback");
        await loadFeedback(); render(); notice(L("اتحدثت الحالة","Status updated"), "ok");
      }catch(e){ notice(L("ما اتحدثتش","Could not update"), "error"); }
    }));
  document.querySelectorAll("[data-fb-delete]").forEach(btn =>
    btn.addEventListener("click", async () => {
      if(!confirm(L("تمسح دي نهائي؟","Delete this for good?"))) return;
      try{
        const response = await fetch(FEEDBACK_API + "/admin/delete", {method:"POST",
          headers:{"Content-Type":"application/json","X-Admin":admin},
          body:JSON.stringify({id:btn.dataset.fbDelete})});
        if(!response.ok) throw new Error("feedback");
        await loadFeedback(); render(); notice(L("اتمسحت","Deleted"), "ok");
      }catch(e){ notice(L("ما اتمسحتش","Could not delete"), "error"); }
    }));
  if(feedbackItems === null) loadFeedback().then(() => { if(view === "feedback") render(); })
    .catch(() => { feedbackItems = []; if(view === "feedback") render(); });
}
