"use strict";
(()=>{
 const m=JSON.parse(document.getElementById("geometry-model").textContent),$=id=>document.getElementById(id);
 const el=(tag,cls,txt)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined)n.textContent=String(txt);return n};
 const makeButton=(txt,cls)=>{const b=el("button",cls,txt);b.type="button";return b};
 const badge=s=>el("span","badge "+s.toLowerCase(),s);
 const textNumber=n=>n===null?"Unknown":String(n);
 const value=(n,unit)=>n===null?"Unknown":String(n)+(unit?" "+unit:"");
 const range=(v,unit)=>v===null?"Unknown":String(v[0])+" – "+String(v[1])+" "+unit;
 const valueAt=(side,i)=>side.dimensions_m===null?null:side.dimensions_m[i];
 const rangeAt=(side,i)=>side.dimension_bounds_m===null?null:side.dimension_bounds_m[i];
 const identity=a=>a===null?"Unknown":a;
 const descriptions={
   PASS:"All required recorded fixture checks passed. This does not certify a solid, a manufacturing part, or a real model.",
   FAIL:"At least one recorded constraint failed. A failing check is not overridden by successful measurements elsewhere.",
   HOLD:"Required observations are missing, unsupported, or not eligible. No successful acceptance can be inferred."
 };
 const reasons={
   PASS:"The selected fixture observation satisfies this rule.",
   FAIL:"The recorded observation violates this fixture rule.",
   HOLD:"This check is not established. Missing or unsupported evidence cannot pass."
 };
 const order={FAIL:0,HOLD:1,PASS:2};
 const counts=Object.fromEntries(Object.keys(order).map(s=>[s,m.checks.filter(x=>x.status===s).length]));
 $("verdict").className="verdict "+m.verdict.toLowerCase();$("verdict-word").textContent=m.verdict;$("verdict-detail").textContent=descriptions[m.verdict];
 rows($("decision-binding"),[["Policy comparison",m.policy_verdict],["Receipt verdict",m.receipt.verdict],
  ["Verified receipts",String(m.receipt.verified_checks)+" / "+String(m.receipt.required_checks)]]);
 $("decision-binding").append(el("p","",m.receipt.reason_label));
 for(const s of ["PASS","FAIL","HOLD"]){$("state-counts").append(el("span","state-count",counts[s]+" policy "+s))}
 function rows(where,values){
   for(const [k,v] of values){const d=el("div","data-line");d.append(el("span","",k),el("strong","",v));where.append(d)}
 }
 function card(label,main,unit,details,note){
   const d=el("article","metric-card"),h=el("div","card-heading");h.append(el("h3","",label),el("span","tag","Recorded"));d.append(h);
   const v=el("div","metric-value",textNumber(main));if(main!==null&&unit)v.append(el("small",""," "+unit));d.append(v);
   const table=el("div","metric-table");rows(table,details);d.append(table);
   if(note)d.append(el("p","",note));$("measurement-grid").append(d)
 }
 for(const [i,axis] of ["X","Y","Z"].entries()){
   card(axis+" extent",valueAt(m.candidate,i),"m",[
    ["Baseline read",value(valueAt(m.baseline,i),"m")],
    ["Candidate allowed range",range(rangeAt(m.candidate,i),"m")],
    ["Baseline allowed range",range(rangeAt(m.baseline,i),"m")],
    ["Declared length tolerance",value(m.tolerance===null?null:m.tolerance.length_m,"m")]
   ],"Candidate extent (recorded, not a coordinate or a model preview).")
 }
 card("Eligible volume magnitude",m.candidate.volume_m3,"m³",[
   ["Baseline read",value(m.baseline.volume_m3,"m³")],
   ["Candidate allowed range",range(m.candidate.volume_bounds_m3,"m³")],
   ["Baseline allowed range",range(m.baseline.volume_bounds_m3,"m³")],
   ["Declared volume tolerance",value(m.tolerance===null?null:m.tolerance.volume_m3,"m³")]
 ],"Magnitude of a measured signed volume for one eligible closed oriented indexed component. Not a certified solid or union volume.");
 // Each projected topology field is a validated bounded numeric counter;
 // null fields remain unknown, not zero. No vertices or coordinates shown.
 const topologyLabels={
  vertex_count:"Indexed vertices",triangle_count:"Triangles",boundary_edges:"Boundary edges",
  non_manifold_edges:"Nonmanifold edges",non_manifold_vertices:"Nonmanifold vertices",
  duplicate_faces:"Duplicate faces",degenerate_faces:"Degenerate faces",
  inconsistent_orientation_edges:"Orientation defects",components:"Components"
 };
 const topo=el("article","metric-card"),th=el("div","card-heading");
 th.append(el("h3","","Topology observations"),el("span","tag","Baseline → candidate"));topo.append(th);
 const topoTable=el("div","metric-table");
 if(m.baseline.topology!==null||m.candidate.topology!==null){
  for(const [k,label] of Object.entries(topologyLabels)){
   const b=m.baseline.topology===null?null:m.baseline.topology[k],c=m.candidate.topology===null?null:m.candidate.topology[k];
   rows(topoTable,[[label,textNumber(b)+" → "+textNumber(c)]]);
  }
 }else rows(topoTable,[["Measured counters","Unknown"]]);
 topo.append(topoTable,el("p","","Indexed topology observations only; not manifold-solid certification."));
 $("measurement-grid").append(topo);
 const preserved=el("article","metric-card");const ph=el("div","card-heading");ph.append(el("h3","","Protected references"),el("span","tag","Status counts"));preserved.append(ph);
 const selectedRefs=m.checks.filter(x=>x.category==="protected");
 if(!selectedRefs.length)preserved.append(el("p","","No protected-reference check was recorded."));
 else{
  const kinds=new Map();
  for(const c of selectedRefs){
   if(!kinds.has(c.rule_label))kinds.set(c.rule_label,{PASS:0,FAIL:0,HOLD:0});
   kinds.get(c.rule_label)[c.status]++;
  }
  for(const [label,counts] of kinds)rows(preserved,[[label,["PASS","FAIL","HOLD"].map(s=>counts[s]+" "+s).join(" · ")]]);
 }
 preserved.append(el("p","","Local pivot and mesh identity results refer to protected fixture references. No coordinates or raw model bytes are shown."));
 $("measurement-grid").append(preserved);
 $("metric-note").textContent=(m.receipt.metrics_current?
  "Current receipt inventory binds the policy observations. ":
  "Receipt verification is incomplete or not current. Displayed policy observations are not current receipt-proven acceptance. ")+"A null extent or volume is Unknown. Declared intervals use the stated tolerance; eligible volume magnitude does not certify solid validity.";
 $("total-checks").textContent=m.checks.length+" recorded check"+(m.checks.length===1?"":"s");
 let selected=[...m.checks].sort((a,b)=>order[a.status]-order[b.status])[0]||null,filter="all",rowMap=new Map();
 const filters=[...document.querySelectorAll("[data-filter]")];
 function matches(c){return filter==="all"||filter==="attention"&&c.status!=="PASS"||filter==="pass"&&c.status==="PASS"}
 function choose(c){selected=c;drawRows();drawDetail();if(window.matchMedia("(max-width:990px)").matches){$("check-detail").focus({preventScroll:true});$("check-detail").scrollIntoView({block:"start",behavior:"auto"})}else{const b=rowMap.get(c.check_alias);if(b)b.focus({preventScroll:true})}}
 function back(){const b=selected&&rowMap.get(selected.check_alias)||filters.find(x=>x.dataset.filter===filter)||filters[0];if(b){b.focus({preventScroll:true});b.scrollIntoView({block:"nearest",behavior:"auto"})}}
 function drawRows(){
  rowMap=new Map();$("check-list").replaceChildren();
  const visible=m.checks.filter(matches).sort((a,b)=>order[a.status]-order[b.status]);
  $("count-shown").textContent=visible.length+" / "+m.checks.length+" shown";
  $("selection-note").textContent=selected&&!matches(selected)?"Selected check is outside this filter; detail remains pinned.":"";
  for(const c of visible){
   const b=makeButton("","check-row"),copy=el("div","");
   b.setAttribute("aria-pressed",String(selected===c));b.setAttribute("aria-controls","check-detail");
   copy.append(el("strong","",c.rule_label),el("small","",c.node_alias===null?"No node binding":c.node_alias),el("small","",c.reason_label));
   b.append(copy,badge(c.status));b.addEventListener("click",()=>choose(c));rowMap.set(c.check_alias,b);$("check-list").append(b)
  }
  if(!visible.length)$("check-list").append(el("p","empty-note","No checks match this view."))
 }
 function drawDetail(){
  const d=$("check-detail");d.replaceChildren();
  if(!selected){d.append(el("p","empty-note","No requirement result is established."));return}
  const c=selected,b=makeButton("← Back to check ledger","back");b.addEventListener("click",back);d.append(b);
  const heading=el("div","detail-title"),copy=el("div","");
  copy.append(el("p","small alias",c.check_alias),el("h3","",c.rule_label));heading.append(copy,badge(c.status));d.append(heading);
  d.append(el("p","detail-callout "+c.status.toLowerCase(),reasons[c.status]));
  const detail=el("div","detail-rows");
  rows(detail,[["Recorded requirement",c.rule_label],["Check alias",c.check_alias],["Protected node alias",identity(c.node_alias)],["Policy observation",c.reason_label],["Matrix tolerance",value(m.tolerance===null?null:m.tolerance.matrix_abs,"")]]);
  d.append(detail,el("p","detail-note",c.status==="HOLD"?"Unknown or ineligible evidence is not a passing check. No inverse conclusion is established.":"This policy result is limited to the exact fixture rule. Receipt evidence is summarized separately; no per-node alias association or action authority is inferred."));
 }
 for(const f of filters)f.addEventListener("click",()=>{filter=f.dataset.filter;for(const other of filters)other.setAttribute("aria-pressed",String(other===f));drawRows()});
 rows($("scope-identities"),[["Contract alias",identity(m.contract_alias)],["Baseline artifact alias",identity(m.baseline.artifact_alias)],["Candidate artifact alias",identity(m.candidate.artifact_alias)],["Actual action authority","None"],["Engineering / manufacturing certification","None"]]);
 rows($("receipt-detail"),[["Receipt scope alias",m.receipt.scope_alias],["Attempt alias",m.receipt.attempt_alias],["Receipt contract alias",m.receipt.contract_alias],
  ["Baseline revision alias",m.receipt.baseline_revision_alias],["Candidate revision alias",m.receipt.candidate_revision_alias],
  ["Receipt inventory alias",identity(m.receipt.receipt_inventory_alias)],
  ["Recorded receipts",String(m.receipt.recorded_checks)+" / "+String(m.receipt.required_checks)],
  ["Verified receipts",String(m.receipt.verified_checks)+" / "+String(m.receipt.required_checks)]]);
 const reasonsBlock=el("div","receipt-reasons");
 for(const r of m.receipt.reason_counts)rows(reasonsBlock,[[r.label,String(r.count)]]);
 $("receipt-detail").append(reasonsBlock);
 $("binding-note").textContent=m.contract_alias===null?"No exact validated contract binding is established; acceptance is not available.":"Displayed policy and receipt aliases use separate opaque domains. Their relationship is established by the selected core fixture binding, not by comparing aliases. Raw files, digests, geometry and pivot coordinates are not embedded.";
 drawRows();drawDetail();
})();
