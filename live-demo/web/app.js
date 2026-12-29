"use strict";
const $=id=>document.getElementById(id);
let config=null, job=null, result=null, selected=null, generation=0, scanning=false;
function el(tag,text,cls){const node=document.createElement(tag);node.textContent=text;if(cls)node.className=cls;return node;}
function status(text,error=false){$("status").textContent=text;$("status").className=error?"statusline error":"statusline";}
async function api(path,body){
  const res=await fetch(path,body===undefined?{}:{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  let payload;try{payload=await res.json()}catch{throw Error("Server returned an unexpected response. Try again shortly.")}
  if(!res.ok)throw Error(payload.error||"Request failed.");
  return payload;
}
function repoInfo(){
  const isCustom=$("repository").value==="custom";
  $("custom-field").hidden=!isCustom;
  $("repo-url").disabled=scanning||!isCustom;
  const repo=config.repositories.find(r=>r.id===$("repository").value);
  $("repo-info").textContent=repo?repo.repository+" · pinned "+repo.commit.slice(0,12)+" · "+repo.files.length+" reviewed files":isCustom?"Default branch is resolved and pinned when the scan starts.":"";
}
async function initialize(){
  config=await api("/api/config");
  $("repository").replaceChildren();
  for(const r of config.repositories){const option=el("option",r.name+" — "+r.description);option.value=r.id;$("repository").append(option);}
  if(config.custom_repositories){const option=el("option","Custom public GitHub repository");option.value="custom";$("repository").append(option);}
  $("repository").disabled=false;$("run").disabled=false;
  repoInfo();
  status(config.ai.configured?"Ready to run a fresh scan. AI: "+config.ai.provider+".":"Ready to scan. AI provider is not configured on this server.");
}
async function start(){
  if(scanning)return;
  const payload={repository:$("repository").value};
  if(payload.repository==="custom"){
    const url=$("repo-url").value.trim();
    if(!/^https:\/\/github\.com\/[A-Za-z0-9-]+\/[A-Za-z0-9_.-]+\/?$/.test(url)){status("Enter a public GitHub repository URL (https://github.com/owner/project).",true);$("repo-url").focus();return;}
    payload.repo_url=url;
  }
  scanning=true;
  const thisGeneration=++generation;
  $("run").disabled=true;$("repository").disabled=true;$("repo-url").disabled=true;$("detail").hidden=true;$("output").hidden=true;$("empty").hidden=true;
  result=null;job=null;selected=null;
  status("Resolving GitHub source and starting real Trivy checks…");
  const started=Date.now();
  try{
    const created=await api("/api/scans",payload);
    job=created.id;
    for(let i=0;i<180;i++){
      const data=await api("/api/scans/"+encodeURIComponent(job));
      if(thisGeneration!==generation)return;
      if(data.status==="done"){
        result=data.result;
        display();
        status("Live scan complete — "+result.report.decision+" · "+result.report.duration_seconds+" seconds.");
        return;
      }
      if(data.status==="error")throw Error(data.error||"Scan did not complete.");
      status("Scan running… "+Math.floor((Date.now()-started)/1000)+"s elapsed.");
      await new Promise(resolve=>setTimeout(resolve,2000));
    }
    throw Error("Scan did not complete before the browser timeout. Try again later.");
  }catch(e){status(e.message,true);$("empty").hidden=false;}
  finally{if(thisGeneration===generation){scanning=false;$("run").disabled=false;$("repository").disabled=false;repoInfo();}}
}
function display(){
  const r=result.report,source=result.source;
  $("output").hidden=false;$("empty").hidden=true;
  $("target").textContent=r.target;
  $("metadata").textContent=[r.scanner,new Date(r.created_at).toLocaleString(),r.coverage+" config check records",r.duration_seconds+" s"].join(" · ");
  $("commit-link").href="https://github.com/"+source.repository+"/commit/"+source.commit;
  $("commit-link").textContent="Commit "+source.commit.slice(0,12)+" ↗";
  $("decision").className="decision "+r.decision;$("decision").textContent=r.decision+" · "+r.threshold;
  $("metrics").replaceChildren();
  for(const [label,value] of [["Check records",r.coverage],["Total findings",r.findings.length],["Critical",r.findings.filter(f=>f.severity==="CRITICAL").length],["High",r.findings.filter(f=>f.severity==="HIGH").length]]){
    const card=el("div","","card metric");card.append(el("p",label),el("strong",String(value)));$("metrics").append(card);
  }
  $("scope").textContent=source.scope+" · "+source.check_bundle+(source.terraform_files_excluded?" · "+source.terraform_files_excluded+" Terraform files excluded":"");
  $("files").replaceChildren();for(const f of source.files)$("files").append(el("li",f.path+" · "+f.sha256.slice(0,12)+"…"));
  $("severity").value="";$("search").value="";
  renderFindings();
  if(r.findings.length)detail(0);
}
function renderFindings(){
  if(!result)return;
  const sev=$("severity").value,q=$("search").value.toLowerCase();
  const matches=result.report.findings.map((f,i)=>({f,i})).filter(({f})=>(!sev||f.severity===sev)&&[f.id,f.title,f.target].join(" ").toLowerCase().includes(q));
  $("match-count").textContent=matches.length+" matching";
  $("none").hidden=matches.length!==0;$("findings").replaceChildren();
  for(const {f,i} of matches){const tr=el("tr",""),td=el("td","");td.append(el("span",f.severity,"pill "+f.severity));
    const title=el("td",""),button=el("button",f.title||f.id);button.type="button";button.addEventListener("click",()=>detail(i));title.append(button,el("small",f.id));
    tr.append(td,title,el("td",f.target+(f.line?":"+f.line:"")));$("findings").append(tr);}
}
function detail(i){
  if(!result)return;
  selected=i;const f=result.report.findings[i];$("detail").hidden=false;$("finding-title").textContent=f.title||f.id;
  $("finding-meta").textContent=[f.id,f.severity,f.target+(f.line?":"+f.line:"")].join(" · ");
  $("evidence").textContent=f.description||"No additional scanner description.";
  $("resolution").textContent=f.resolution||"No scanner remediation supplied. Review the upstream check guidance.";
  $("model").textContent=config.ai.configured?"Requested model: "+config.ai.provider+" · "+config.ai.model:"AI is not configured on the demo server.";
  $("explain").disabled=!config.ai.configured;
  $("ai-result").textContent="";
}
async function explain(){
  if(!result||selected===null||$("explain").disabled)return;
  const index=selected,currentJob=job;
  $("explain").disabled=true;$("ai-result").textContent="Requesting an actual model explanation…";
  try{
    const a=await api("/api/scans/"+encodeURIComponent(currentJob)+"/explain",{finding:index});
    if(currentJob!==job||index!==selected)return;
    $("ai-result").textContent=a.text;
    $("model").textContent=a.provider+" · "+a.model+" · Unverified";
  }catch(e){if(currentJob===job&&index===selected)$("ai-result").textContent=e.message;}
  finally{if(currentJob===job&&index===selected)$("explain").disabled=!config.ai.configured;}
}
$("repository").addEventListener("change",repoInfo);
$("run").addEventListener("click",start);
$("severity").addEventListener("change",renderFindings);
$("search").addEventListener("input",renderFindings);
$("explain").addEventListener("click",explain);
initialize().catch(e=>status(e.message,true));
