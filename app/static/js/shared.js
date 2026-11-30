const $=s=>document.querySelector(s), esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const SEV=['Critical','High','Medium','Low'],COL={Critical:'var(--crit)',High:'var(--high)',Medium:'var(--med)',Low:'var(--low)'};
const api=async(u,o)=>{const r=await fetch(u,o&&o.body?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(o.body)}:undefined);const j=await r.json();if(!r.ok)throw new Error(typeof j.detail==='string'?j.detail:JSON.stringify(j.detail));return j};
const toast=m=>{const t=$('#toast');t.textContent=m;t.style.display='block';setTimeout(()=>t.style.display='none',3500)};
const TABS=[['overview','Overview'],['try','Try an attack'],['scan','Run a scan'],['findings','Results & review'],['library','Test library']];let tab='overview',S={runs:[],run:null};
$('#tabs').innerHTML=TABS.map(([k,l])=>`<button role="tab" data-k="${k}">${l}</button>`).join('');
$('#tabs').onclick=e=>{if(e.target.dataset.k){tab=e.target.dataset.k;render()}};
const runLabel=r=>`#${r.id} ${r.target} (${r.suite}) score ${r.summary.security_score}`;
const bar=(s,max)=>{const n=SEV.reduce((a,k)=>a+s.severity[k],0);return `<div class="bar" title="${SEV.map(k=>k+': '+s.severity[k]).join(', ')}"><div style="display:flex;height:100%;width:${n?Math.max(2,n/max*100):0}%">${SEV.map(k=>s.severity[k]?`<i style="flex:${s.severity[k]};background:${COL[k]}"></i>`:'').join('')}</div></div>`};
const total=s=>SEV.reduce((a,k)=>a+s.severity[k],0);
async function render(){
  document.querySelectorAll('#tabs button').forEach(b=>b.setAttribute('aria-selected',b.dataset.k===tab));
  S.runs=await api('/api/runs'); if(!S.run||!S.runs.find(r=>r.id===S.run))S.run=S.runs[0]?.id;
  await ({overview,findings,scan,library,try:manualTest})[tab]();
}
const runPicker=()=>`<label>Run <select id="runsel">${S.runs.map(r=>`<option value="${r.id}" ${r.id===S.run?'selected':''}>${esc(runLabel(r))}</option>`).join('')}</select></label>`;
const bindPicker=()=>{const s=$('#runsel');if(s)s.onchange=()=>{S.run=+s.value;render()}};
