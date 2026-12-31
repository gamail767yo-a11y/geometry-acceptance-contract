/* Deterministic local DOM contract harness; not a visual browser capture. */
"use strict";
const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const model=JSON.parse(fs.readFileSync(process.argv[2],"utf8")),js=fs.readFileSync(process.argv[3],"utf8");
class Node {
 constructor(tag){this.tag=tag;this.children=[];this._text="";this.attrs={};this.callbacks={};this.className="";this.dataset={};}
 set textContent(v){this._text=String(v);this.children=[];}
 get textContent(){return this._text+this.children.map(n=>n.textContent).join(" ");}
 append(...n){this.children.push(...n)}
 replaceChildren(...n){this._text="";this.children=n;}
 setAttribute(k,v){this.attrs[k]=String(v)}
 addEventListener(k,fn){this.callbacks[k]=fn}
 click(){if(this.callbacks.click)this.callbacks.click()}
 focus(){active=this}
 scrollIntoView(){}
}
let active=null;const ids={};
for(const id of ["geometry-model","verdict","verdict-word","verdict-detail","decision-binding","state-counts","measurement-grid","metric-note","total-checks","check-list","count-shown","selection-note","check-detail","scope-identities","receipt-detail","binding-note"])ids[id]=new Node("div");
ids["geometry-model"].textContent=JSON.stringify(model);
const filters=["all","attention","pass"].map(f=>{const n=new Node("button");n.dataset.filter=f;return n});
const document={getElementById:id=>ids[id],createElement:tag=>new Node(tag),querySelectorAll:s=>{assert.equal(s,"[data-filter]");return filters}};
vm.runInNewContext(js,{document,window:{matchMedia:()=>({matches:true})}});
assert.equal(ids["verdict-word"].textContent,model.verdict);
assert(ids["decision-binding"].textContent.includes(model.policy_verdict));
assert(ids["decision-binding"].textContent.includes(String(model.receipt.verified_checks)+" / "+String(model.receipt.required_checks)));
assert(ids["measurement-grid"].textContent.includes("Eligible volume magnitude"));
if(model.candidate.volume_m3===null)assert.match(ids["measurement-grid"].textContent,/Eligible volume magnitude Recorded Unknown/);
assert.equal(ids["measurement-grid"].children.length,6);
assert.match(ids["metric-note"].textContent,model.receipt.metrics_current?/Current receipt inventory binds/:/not current receipt-proven acceptance/);
assert.equal(ids["count-shown"].textContent,model.checks.length+" / "+model.checks.length+" shown");
filters[1].click();const needs=model.checks.filter(c=>c.status!=="PASS").length;
assert.equal(ids["count-shown"].textContent,needs+" / "+model.checks.length+" shown");
filters[2].click();assert.equal(ids["count-shown"].textContent,(model.checks.length-needs)+" / "+model.checks.length+" shown");
filters[0].click();const first=ids["check-list"].children[0];first.click();assert.equal(active,ids["check-detail"]);
assert.match(ids["check-detail"].textContent,/Policy observation/);
ids["check-detail"].children[0].click();assert.equal(active,ids["check-list"].children[0]);
assert.equal(ids["geometry-model"].textContent,JSON.stringify(model));
console.log("GEOMETRY_DOM_OK",model.verdict);
