let scoreChart, detectChart;
const form=document.getElementById('evaluateForm');
form.addEventListener('submit',async(e)=>{
  e.preventDefault(); const btn=document.getElementById('runBtn'); const err=document.getElementById('error');
  err.textContent=''; btn.textContent='Analyzing...'; form.classList.add('loading');
  const data=new FormData(form); data.set('use_ai',document.getElementById('useAi').checked?'true':'false');
  try{
    const res=await fetch('/api/evaluate',{method:'POST',body:data}); const payload=await res.json();
    if(!res.ok) throw new Error(payload.error||'Xử lý thất bại'); render(payload);
  }catch(ex){err.textContent=ex.message;}finally{btn.textContent='Phân tích';form.classList.remove('loading');}
});
function render(data){
  document.getElementById('resultArea').hidden=false; const s=data.summary;
  document.getElementById('metrics').innerHTML=[['Tổng kỹ thuật',s.total],['Phát hiện',s.detected],['Bỏ sót',s.missed],['Điểm trung bình',s.average_score],['Phủ baseline',s.baseline_coverage+'%']].map(x=>`<div class="metric"><span>${x[0]}</span><b>${x[1]}</b></div>`).join('');
  document.getElementById('baselineText').textContent=`${s.level.name}: phát hiện ${s.baseline_detected}/${s.baseline_techniques_in_test} kỹ thuật thuộc baseline trong tập kiểm thử.`;
  document.getElementById('jsonLink').href=`/api/reports/${data.job_id}/json`; document.getElementById('mdLink').href=`/api/reports/${data.job_id}/md`;
  document.getElementById('resultBody').innerHTML=data.results.map(r=>{
    const ev=(r.rule_evidence||[])[0]||{}; const standards=(r.compliance.standards||[]).flatMap(x=>x.controls.map(c=>`${x.id}: ${c.id}`));
    const rec=(r.recommendations||[]).slice(0,3); const missing=(r.missing_telemetry||[]).slice(0,2);
    return `<tr><td><b>${esc(r.technique)}</b><br><span class="muted">${esc(r.technique_name||'')}</span></td><td>${esc(r.title||'')}<br><span class="muted">${esc(r.attack_type||'')}</span></td><td><span class="score">${r.score}</span>/100<br><span class="muted">Rule ${r.rule_score} · AI ${r.ai_score}</span></td><td><span class="pill ${r.detected?'ok':'bad'}">${r.detected?'Detected':'Missed'}</span>${r.compliance.required_by_level_baseline?'<br><span class="tag">Baseline cấp độ</span>':''}</td><td class="evidence">${ev.rule_id?`Rule ${esc(ev.rule_id)} · Event ${esc(ev.event_id||'N/A')}<br>${esc(ev.reason||'')}`:'Không có evidence mạnh'}</td><td>${standards.length?standards.map(x=>`<span class="tag">${esc(x)}</span>`).join(' '):'<span class="muted">Chưa ánh xạ</span>'}</td><td>${[...missing,...rec].length?[...missing,...rec].map(x=>`• ${esc(x)}`).join('<br>'):'Tăng logging và MITRE mapping cho rule liên quan.'}</td></tr>`;
  }).join('');
  draw(data.results); document.getElementById('resultArea').scrollIntoView({behavior:'smooth'});
}
function draw(rows){
  if(scoreChart)scoreChart.destroy(); if(detectChart)detectChart.destroy();
  scoreChart=new Chart(document.getElementById('scoreChart'),{type:'bar',data:{labels:rows.map(r=>r.technique),datasets:[{label:'Detection score',data:rows.map(r=>r.score)}]},options:{scales:{y:{beginAtZero:true,max:100}},plugins:{legend:{display:false}}}});
  const detected=rows.filter(r=>r.detected).length;
  detectChart=new Chart(document.getElementById('detectChart'),{type:'doughnut',data:{labels:['Detected','Missed'],datasets:[{data:[detected,rows.length-detected]}]},options:{plugins:{legend:{position:'bottom'}}}});
}
function esc(v){return String(v??'').replace(/[&<>'"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;',"'":'&#39;','"':'&quot;'}[c]));}
