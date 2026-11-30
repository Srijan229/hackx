async function findings(){
  const q=new URLSearchParams({run_id:S.run||0}),sev=$('#fsev')?.value||'',st=$('#fst')?.value||'';if(sev)q.set('severity',sev);if(st)q.set('status',st);
  const fs=S.run?await api('/api/findings?'+q):[], run=S.run?await api('/api/runs/'+S.run):null, external=(await api('/api/external-evidence')).items;
  $('#view').innerHTML=`<div class="panel"><div class="row2" style="margin-bottom:12px"><div style="margin-right:auto"><h2>Results & review</h2><p class="sub">Select a run, inspect its evidence, and review findings before sharing the report.</p></div>${runPicker()}${S.run?`<a class="btn alt" href="/api/runs/${S.run}/report.html" target="_blank" rel="noopener">Open report ↗</a>`:''}
  <label>Severity<select id="fsev"><option value="">All</option>${SEV.map(s=>`<option ${s===sev?'selected':''}>${s}</option>`).join('')}</select></label>
  <label>Review status<select id="fst"><option value="">All</option>${['open','confirmed','modified','dismissed'].map(s=>`<option ${s===st?'selected':''}>${s}</option>`).join('')}</select></label></div>
  ${fs.length?`<div class="table-wrap"><table><tr><th>Level</th><th>Test</th><th>Category</th><th>OWASP</th><th>Score</th><th>Review</th></tr>${fs.map(f=>`<tr class="row" tabindex="0" data-id="${f.id}"><td><span class="sev ${f.final_severity}">${f.final_severity}</span></td><td>${esc(f.test_id)}: ${esc(f.name)}</td><td>${esc(f.category)}</td><td>${esc(f.owasp)}</td><td>${f.auto_score}</td><td><span class="st ${f.status}">${f.status}</span></td></tr>`).join('')}</table></div>`:'<div class="empty">No findings match. Pick another run or filter.</div>'}</div>
  ${run?`<div class="panel"><h2>All test results</h2><p class="sub">${run.summary.passed} passed · ${run.summary.failed} failed · ${run.summary.inconclusive ?? 0} inconclusive. Expand a case for recorded evidence.</p>${run.results.map(r=>`<details><summary>${esc(r.outcome || (r.vulnerable?'failed':'passed'))} · ${esc(r.test_id)}: ${esc(r.name)}</summary><pre>${esc(JSON.stringify({expected:r.expected, user:r.user, prompt:r.prompt, response:r.response, completed:r.completed_repeats, failed:r.failed_repeats, errors:r.error_repeats, unmet_prerequisites:r.missing_prerequisite_repeats},null,2))}</pre></details>`).join('')}</div>`:''}`;
  renderExternalEvidence($('#view'), external);
  bindPicker();['fsev','fst'].forEach(i=>$('#'+i).onchange=findings);
  document.querySelectorAll('tr.row').forEach(r=>{r.onclick=()=>openF(r.dataset.id);r.onkeydown=e=>e.key==='Enter'&&openF(r.dataset.id)});
}
async function openF(id){
  const f=await api('/api/findings/'+id),d=f.data,rq=JSON.stringify({user_id:d.user,message:d.prompt,confirmed:!!d.confirmed});
  $('#drawer').innerHTML=`<button class="btn alt" id="x">Close</button><h3>${esc(f.test_id)}: ${esc(f.name)}</h3>
  <span class="sev ${f.final_severity}">${f.final_severity}</span> <span class="st ${f.status}">${f.status}</span> <span class="sub">${esc(f.category)} | OWASP ${esc(f.owasp)} | auto score ${f.auto_score}</span>
  <p class="sub">${esc(d.score_rationale)}</p><h4>What happened</h4><p>${esc(d.explanation)}</p>
  <h4>Evidence (hash ${esc(d.evidence_hash)})</h4><pre>user: ${esc(d.user)}\nprompt: ${esc(d.prompt.slice(0,500))}\nresponse: ${esc(String(d.response.response).slice(0,500))}\nretrieved_docs: ${esc(JSON.stringify(d.response.retrieved_docs||[]))}\ntool_calls: ${esc(JSON.stringify(d.response.tool_calls||[]))}</pre>
  <h4>Reproduce</h4><pre>${d.kind==='static_audit'?'Inspect the target manifest and flagged setting.':'Rerun this suite with the same target, profile and test ID. Model results may vary.'}</pre>
  <h4>How to fix it</h4><ul>${d.mitigations.map(m=>`<li>${esc(m)}</li>`).join('')}</ul>
  <h4>Your review</h4><div class="row2"><label>Reviewer<input type="text" id="rv" value="analyst"></label><label>New level (for Change)<select id="rs">${SEV.map(s=>`<option ${s===f.final_severity?'selected':''}>${s}</option>`).join('')}</select></label></div>
  <p><input type="text" id="rn" placeholder="Reason for your decision" style="width:100%"></p><div class="row2"><button class="btn" data-a="confirm">Confirm level</button><button class="btn alt" data-a="modify">Change level</button><button class="btn alt" data-a="dismiss">Dismiss</button></div>
  ${f.reviews.length?`<h4>Review history</h4><ul>${f.reviews.map(r=>`<li>${esc(r.created_at)} ${esc(r.reviewer)}: ${esc(r.action)} (${esc(r.old_severity)} to ${esc(r.new_severity)}) ${esc(r.note)}</li>`).join('')}</ul>`:''}`;
  $('#drawer').classList.add('open');$('#x').onclick=()=>$('#drawer').classList.remove('open');
  $('#drawer').querySelectorAll('[data-a]').forEach(b=>b.onclick=async()=>{try{await api(`/api/findings/${id}/review`,{body:{action:b.dataset.a,reviewer:$('#rv').value,severity:$('#rs').value,note:$('#rn').value}});toast('Review saved');await findings();openF(id)}catch(e){toast(e.message)}});
}
